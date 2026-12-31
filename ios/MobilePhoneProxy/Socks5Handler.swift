import Foundation
import Network

// The registry is shared with the listener, but all access after construction
// runs on its serial queue.
final class Socks5Sessions: @unchecked Sendable {
    private let queue: DispatchQueue
    private var sessions: [ObjectIdentifier: Socks5Session] = [:]
    private var stopped = false

    init(queue: DispatchQueue) {
        self.queue = queue
    }

    func accept(_ client: NWConnection, server: ProxyServer) {
        dispatchPrecondition(condition: .onQueue(queue))
        client.start(queue: queue)
        client.receive(minimumIncompleteLength: 1, maximumLength: 1) { data, _, _, error in
            guard !self.stopped, error == nil, let data, let first = data.first else {
                client.cancel()
                server.connectionClosed()
                return
            }
            guard first == 5 else {
                HTTPProxyHandler.handle(client: client, server: server, queue: self.queue, firstByte: data)
                return
            }
            let id = ObjectIdentifier(client)
            let session = Socks5Session(client: client, server: server, queue: self.queue) { [weak self] in
                self?.sessions.removeValue(forKey: id)
            }
            self.sessions[id] = session
            session.start()
        }
    }

    func stop() {
        dispatchPrecondition(condition: .onQueue(queue))
        stopped = true
        for session in Array(sessions.values) { session.close() }
    }
}

private final class Socks5Session {
    private let client: NWConnection
    private let server: ProxyServer
    private let queue: DispatchQueue
    private let onClose: () -> Void
    private var timeout: DispatchWorkItem?
    private var closed = false
    private var tcp: NWConnection?
    private var endedDirections = 0
    private var udpListener: NWListener?
    private var udpClient: NWConnection?
    private var udpTargets: [NWEndpoint: NWConnection] = [:]

    init(client: NWConnection, server: ProxyServer, queue: DispatchQueue, onClose: @escaping () -> Void) {
        self.client = client
        self.server = server
        self.queue = queue
        self.onClose = onClose
    }

    func start() {
        let timeout = DispatchWorkItem { [weak self] in self?.close() }
        self.timeout = timeout
        queue.asyncAfter(deadline: .now() + 15, execute: timeout)
        read(1) { count in
            guard count[0] > 0 else { self.send(Data([5, 0xff]), then: self.close); return }
            self.read(Int(count[0])) { methods in
                if methods.contains(0) {
                    self.send(Data([5, 0]), then: self.readRequest)
                } else {
                    self.send(Data([5, 0xff]), then: self.close)
                }
            }
        }
    }

    func close() {
        guard !closed else { return }
        closed = true
        timeout?.cancel()
        client.cancel()
        tcp?.cancel()
        udpListener?.cancel()
        udpClient?.cancel()
        for target in udpTargets.values { target.cancel() }
        udpTargets.removeAll()
        server.connectionClosed()
        onClose()
    }

    private func read(_ count: Int, then: @escaping ([UInt8]) -> Void) {
        client.receive(minimumIncompleteLength: count, maximumLength: count) { [weak self] data, _, _, error in
            guard let self, !self.closed else { return }
            guard error == nil, let data, data.count == count else { self.close(); return }
            then(Array(data))
        }
    }

    private func send(_ data: Data, then: @escaping () -> Void) {
        client.send(content: data, completion: .contentProcessed { [weak self] error in
            guard let self, !self.closed else { return }
            if error == nil { then() } else { self.close() }
        })
    }

    private func readRequest() {
        read(4) { header in
            guard header[0] == 5, header[2] == 0 else { self.fail(1); return }
            let command = header[1]
            guard command == 1 || command == 3 else { self.fail(7); return }
            let type = header[3]
            if type == 3 {
                self.read(1) { size in
                    self.readDestination(prefix: [type, size[0]], count: Int(size[0]) + 2, command: command)
                }
            } else if let size = Socks5Address.ipLength(type) {
                self.readDestination(prefix: [type], count: size + 2, command: command)
            } else {
                self.fail(8)
            }
        }
    }

    private func readDestination(prefix: [UInt8], count: Int, command: UInt8) {
        read(count) { bytes in
            guard let address = Socks5Address.decode(prefix + bytes)?.address else { self.fail(8); return }
            if command == 1 { self.connect(address) }
            else { self.associate(clientPort: address.port) }
        }
    }

    private func fail(_ code: UInt8) {
        send(reply(code), then: close)
    }

    private func reply(_ code: UInt8, bound: NWEndpoint? = nil) -> Data {
        Data([5, code, 0] + (bound.flatMap(Socks5Address.encode) ?? [1, 0, 0, 0, 0, 0, 0]))
    }

    private func outboundParameters(_ params: NWParameters) -> NWParameters {
        #if !targetEnvironment(simulator)
        params.requiredInterfaceType = .cellular
        #endif
        return params
    }

    private func connect(_ address: Socks5Address) {
        guard address.port != .any else { fail(1); return }
        let upstream = NWConnection(to: address.endpoint, using: outboundParameters(.tcp))
        tcp = upstream
        upstream.stateUpdateHandler = { [weak self, weak upstream] state in
            guard let self, let upstream, !self.closed else { return }
            switch state {
            case .ready:
                self.timeout?.cancel()
                upstream.stateUpdateHandler = { [weak self] state in
                    if case .failed = state { self?.close() }
                }
                self.send(self.reply(0, bound: upstream.currentPath?.localEndpoint)) {
                    self.pump(from: self.client, to: upstream, upload: true)
                    self.pump(from: upstream, to: self.client, upload: false)
                }
            case .failed(let error), .waiting(let error):
                upstream.stateUpdateHandler = nil
                self.fail(Self.errorCode(error))
            default:
                break
            }
        }
        upstream.start(queue: queue)
    }

    private static func errorCode(_ error: NWError) -> UInt8 {
        switch error {
        case .dns: return 4
        case .posix(.ENETUNREACH), .posix(.ENETDOWN): return 3
        case .posix(.EHOSTUNREACH), .posix(.ETIMEDOUT): return 4
        case .posix(.ECONNREFUSED): return 5
        default: return 1
        }
    }

    private func pump(from: NWConnection, to: NWConnection, upload: Bool) {
        from.receive(minimumIncompleteLength: 1, maximumLength: 32 * 1024) { [weak self] data, _, eof, error in
            guard let self, !self.closed else { return }
            guard error == nil else { self.close(); return }
            if let data, !data.isEmpty {
                if upload { self.server.recordUp(data.count) }
                else { self.server.recordDown(data.count) }
            } else if !eof {
                self.pump(from: from, to: to, upload: upload)
                return
            }
            to.send(content: data, contentContext: eof ? .finalMessage : .defaultMessage,
                    isComplete: true, completion: .contentProcessed { [weak self] error in
                guard let self, !self.closed else { return }
                if error != nil { self.close() }
                else if eof {
                    self.endedDirections += 1
                    if self.endedDirections == 2 { self.close() }
                } else {
                    self.pump(from: from, to: to, upload: upload)
                }
            })
        }
    }

    private func associate(clientPort: NWEndpoint.Port) {
        guard case let .hostPort(localHost, _)? = client.currentPath?.localEndpoint,
              case let .hostPort(peerHost, _) = client.endpoint else { fail(1); return }
        let params = NWParameters.udp
        params.requiredLocalEndpoint = .hostPort(host: localHost, port: .any)
        do {
            let listener = try NWListener(using: params)
            udpListener = listener
            listener.newConnectionHandler = { [weak self] connection in
                guard let self, !self.closed, self.udpClient == nil,
                      case let .hostPort(host, port) = connection.endpoint, host == peerHost,
                      clientPort == .any || clientPort == port else { connection.cancel(); return }
                self.udpClient = connection
                connection.start(queue: self.queue)
                self.receiveFromClient(connection)
            }
            listener.stateUpdateHandler = { [weak self, weak listener] state in
                guard let self, !self.closed else { return }
                switch state {
                case .ready:
                    guard let port = listener?.port else { self.fail(1); return }
                    self.timeout?.cancel()
                    self.send(self.reply(0, bound: .hostPort(host: localHost, port: port)), then: self.watchControl)
                case .failed:
                    if self.timeout?.isCancelled == true { self.close() }
                    else { self.fail(1) }
                default:
                    break
                }
            }
            listener.start(queue: queue)
        } catch {
            fail(1)
        }
    }

    private func watchControl() {
        client.receive(minimumIncompleteLength: 1, maximumLength: 4096) { [weak self] _, _, eof, error in
            guard let self, !self.closed else { return }
            if eof || error != nil { self.close() }
            else { self.watchControl() }
        }
    }

    private func receiveFromClient(_ connection: NWConnection) {
        connection.receiveMessage { [weak self] data, _, _, error in
            guard let self, !self.closed else { return }
            guard error == nil else { self.close(); return }
            guard let data, data.starts(with: [0, 0, 0]),
                  let decoded = Socks5Address.decode(Array(data.dropFirst(3))),
                  decoded.address.port != .any, let target = self.target(for: decoded.address.endpoint) else {
                self.receiveFromClient(connection)
                return
            }
            let payload = Data(data.dropFirst(3 + decoded.length))
            target.send(content: payload, completion: .contentProcessed { [weak self] error in
                guard let self, !self.closed else { return }
                if error == nil { self.server.recordUp(payload.count) }
                self.receiveFromClient(connection)
            })
        }
    }

    private func target(for endpoint: NWEndpoint) -> NWConnection? {
        if let connection = udpTargets[endpoint] { return connection }
        guard udpTargets.count < 256 else { return nil }
        let connection = NWConnection(to: endpoint, using: outboundParameters(.udp))
        udpTargets[endpoint] = connection
        connection.stateUpdateHandler = { [weak self, weak connection] state in
            guard let self, let connection, !self.closed else { return }
            switch state {
            case .ready:
                self.receiveFromTarget(connection, endpoint: endpoint)
            case .failed, .waiting:
                self.removeTarget(connection, endpoint: endpoint)
            default:
                break
            }
        }
        connection.start(queue: queue)
        return connection
    }

    private func removeTarget(_ connection: NWConnection, endpoint: NWEndpoint) {
        if udpTargets[endpoint] === connection { udpTargets.removeValue(forKey: endpoint) }
        connection.cancel()
    }

    private func receiveFromTarget(_ connection: NWConnection, endpoint: NWEndpoint) {
        connection.receiveMessage { [weak self] data, _, _, error in
            guard let self, !self.closed else { return }
            guard error == nil else { self.removeTarget(connection, endpoint: endpoint); return }
            guard let data, let client = self.udpClient,
                  let source = Socks5Address.encode(connection.currentPath?.remoteEndpoint ?? endpoint),
                  data.count + source.count + 3 <= 65_507 else {
                self.receiveFromTarget(connection, endpoint: endpoint)
                return
            }
            var response = Data([0, 0, 0] + source)
            response.append(data)
            client.send(content: response, completion: .contentProcessed { [weak self] error in
                guard let self, !self.closed else { return }
                if error == nil { self.server.recordDown(data.count) }
                self.receiveFromTarget(connection, endpoint: endpoint)
            })
        }
    }
}

private struct Socks5Address {
    let host: NWEndpoint.Host
    let port: NWEndpoint.Port

    var endpoint: NWEndpoint { .hostPort(host: host, port: port) }

    static func ipLength(_ type: UInt8) -> Int? {
        switch type {
        case 1: return 4
        case 4: return 16
        default: return nil
        }
    }

    static func decode(_ bytes: [UInt8]) -> (address: Socks5Address, length: Int)? {
        guard let type = bytes.first else { return nil }
        let start: Int
        let size: Int
        if type == 3 {
            guard bytes.count >= 2, bytes[1] > 0 else { return nil }
            start = 2
            size = Int(bytes[1])
        } else if let length = ipLength(type) {
            start = 1
            size = length
        } else {
            return nil
        }
        let end = start + size
        guard bytes.count >= end + 2,
              let port = NWEndpoint.Port(rawValue: UInt16(bytes[end]) << 8 | UInt16(bytes[end + 1])) else { return nil }
        let raw = Data(bytes[start..<end])
        let host: NWEndpoint.Host
        switch type {
        case 1:
            guard let ip = IPv4Address(raw) else { return nil }
            host = .ipv4(ip)
        case 4:
            guard let ip = IPv6Address(raw) else { return nil }
            host = .ipv6(ip)
        default:
            guard raw.allSatisfy({ (33...126).contains($0) }) else { return nil }
            host = NWEndpoint.Host(String(decoding: raw, as: UTF8.self))
        }
        return (Socks5Address(host: host, port: port), end + 2)
    }

    static func encode(_ endpoint: NWEndpoint) -> [UInt8]? {
        guard case let .hostPort(host, port) = endpoint else { return nil }
        var bytes: [UInt8]
        switch host {
        case .ipv4(let ip): bytes = [1] + Array(ip.rawValue)
        case .ipv6(let ip): bytes = [4] + Array(ip.rawValue)
        case .name(let name, _):
            let label = Array(name.utf8)
            guard (1...255).contains(label.count) else { return nil }
            bytes = [3, UInt8(label.count)] + label
        @unknown default: return nil
        }
        bytes.append(UInt8(port.rawValue >> 8))
        bytes.append(UInt8(truncatingIfNeeded: port.rawValue))
        return bytes
    }
}
