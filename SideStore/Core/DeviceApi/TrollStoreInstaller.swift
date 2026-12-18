//
//  TrollStoreInstaller.swift
//  SideStore
//
//  Installs an IPA through TrollStore's helper instead of signing it with an Apple
//  certificate. TrollStore applies its CoreTrust bypass on the device, so the app is
//  installed permanently with no provisioning profile.
//

import Foundation
import Darwin

/*
 The persona override lets an app process spawn a helper as uid 0; the declarations and
 values are the ones TrollApps uses for the same trick (its TSUtil.m).
 */
private let POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE: UInt32 = 1
private let POSIX_SPAWN_PERSONA_SUPERVISOR: uid_t = 99

@_silgen_name("posix_spawnattr_set_persona_np")
private func _set_persona(_ attr: UnsafeMutablePointer<posix_spawnattr_t?>, _ persona: uid_t, _ flags: UInt32) -> Int32

@_silgen_name("posix_spawnattr_set_persona_uid_np")
private func _set_persona_uid(_ attr: UnsafeMutablePointer<posix_spawnattr_t?>, _ uid: uid_t) -> Int32

@_silgen_name("posix_spawnattr_set_persona_gid_np")
private func _set_persona_gid(_ attr: UnsafeMutablePointer<posix_spawnattr_t?>, _ gid: gid_t) -> Int32

enum TrollStoreError: LocalizedError {
    case notInstalled
    case spawnSetup(String)
    case spawnFailed(Int32)
    case helperFailed(Int32)

    var errorDescription: String? {
        switch self {
        case .notInstalled:
            return "TrollStore is not installed on this device."
        case .spawnSetup(let what):
            return "Could not prepare the TrollStore helper (\(what))."
        case .spawnFailed(let code):
            return "Could not start the TrollStore helper (error \(code))."
        case .helperFailed(let status):
            return "trollstorehelper exited with status \(status)."
        }
    }
}

enum TrollStoreInstaller {
    /// Entitlements that make TrollStore's helper insist on developer mode, mirroring its own check.
    /// Developer mode cannot be armed on HakiOS, so installs would fail with status 183 otherwise.
    private static let developerModeEntitlements = [
        "get-task-allow",
        "task_for_pid-allow",
        "com.apple.system-task-ports",
        "com.apple.system-task-ports.control",
        "com.apple.system-task-ports.token.control",
        "com.apple.private.cs.debugger",
    ]

    /// TrollStore keeps its tools inside the app bundle it installed; find it without private APIs.
    private static func trollStoreAppURL() -> URL? {
        let base = "/private/var/containers/Bundle/Application"
        guard let entries = try? FileManager.default.contentsOfDirectory(atPath: base) else { return nil }
        for entry in entries {
            let appURL = URL(fileURLWithPath: base + "/" + entry + "/TrollStore.app")
            if FileManager.default.isExecutableFile(atPath: appURL.appendingPathComponent("trollstorehelper").path) {
                return appURL
            }
        }
        return nil
    }

    static func helperURL() -> URL? {
        trollStoreAppURL()?.appendingPathComponent("trollstorehelper")
    }

    private static func ldidURL() -> URL? {
        guard let appURL = trollStoreAppURL() else { return nil }
        let ldid = appURL.appendingPathComponent("ldid")
        return FileManager.default.isExecutableFile(atPath: ldid.path) ? ldid : nil
    }

    static var isAvailable: Bool { helperURL() != nil }

    /// Installs the IPA at `ipaURL`; returns when TrollStore's helper has finished.
    static func install(ipaURL: URL) async throws {
        guard let helper = helperURL() else { throw TrollStoreError.notInstalled }
        try await spawn(helper.path, ["install", ipaURL.path], asRoot: true)
    }

    /// Strips the entitlements that force developer mode from every Mach-O inside the app,
    /// re-signing them ad-hoc with TrollStore's own ldid. TrollStore re-signs the app when
    /// installing anyway; this only changes what the helper sees when it decides.
    static func stripRestrictedEntitlements(fromAppAt appURL: URL) async throws {
        guard let ldid = ldidURL() else {
            debugLog("[TrollStoreInstaller] no bundled ldid found, skipping entitlement cleanup")
            return
        }

        let fm = FileManager.default
        guard let enumerator = fm.enumerator(at: appURL, includingPropertiesForKeys: [.isRegularFileKey]) else { return }
        var strippedCount = 0

        for case let fileURL as URL in enumerator {
            guard (try? fileURL.resourceValues(forKeys: [.isRegularFileKey]))?.isRegularFile == true,
                  isMachO(fileURL) else { continue }

            guard let raw = try? await captureOutput(ldid.path, ["-e", fileURL.path], asRoot: true),
                  !raw.isEmpty,
                  let plist = try? PropertyListSerialization.propertyList(from: raw, options: [], format: nil),
                  var entitlements = plist as? [String: Any] else { continue }

            var didStrip = false
            for key in developerModeEntitlements where entitlements.removeValue(forKey: key) != nil {
                didStrip = true
            }
            guard didStrip else { continue }

            let entitlementsURL = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".plist")
            let data = try PropertyListSerialization.data(fromPropertyList: entitlements, format: .xml, options: 0)
            try data.write(to: entitlementsURL)
            defer { try? fm.removeItem(at: entitlementsURL) }

            _ = try await captureOutput(ldid.path, ["-S" + entitlementsURL.path, fileURL.path], asRoot: true)
            strippedCount += 1
            debugLog("[TrollStoreInstaller] stripped developer-mode entitlements from \((fileURL.path as NSString).lastPathComponent)")
        }

        if strippedCount > 0 {
            debugLog("[TrollStoreInstaller] cleaned \(strippedCount) binary/binaries before install")
        }
    }

    private static func isMachO(_ url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        guard let magic = try? handle.read(upToCount: 4), magic.count == 4 else { return false }
        let magics: [Data] = [
            Data([0xfe, 0xed, 0xfa, 0xce]), Data([0xfe, 0xed, 0xfa, 0xcf]),
            Data([0xce, 0xfa, 0xed, 0xfe]), Data([0xcf, 0xfa, 0xed, 0xfe]),
            Data([0xca, 0xfe, 0xba, 0xbe]), Data([0xbe, 0xba, 0xfe, 0xca]),
            Data([0xca, 0xfe, 0xba, 0xbf]), Data([0xbf, 0xba, 0xfe, 0xca]),
        ]
        return magics.contains(magic)
    }

    /// Spawns a tool and collects its combined stdout/stderr.
    @discardableResult
    private static func captureOutput(_ path: String, _ args: [String], asRoot: Bool) async throws -> Data {
        var pipeFDs: [Int32] = [0, 0]
        guard pipe(&pipeFDs) == 0 else { throw TrollStoreError.spawnSetup("pipe") }

        var actions: posix_spawn_file_actions_t?
        guard posix_spawn_file_actions_init(&actions) == 0 else {
            close(pipeFDs[0]); close(pipeFDs[1])
            throw TrollStoreError.spawnSetup("actions init")
        }
        defer { posix_spawn_file_actions_destroy(&actions) }
        posix_spawn_file_actions_adddup2(&actions, pipeFDs[1], STDOUT_FILENO)
        posix_spawn_file_actions_adddup2(&actions, pipeFDs[1], STDERR_FILENO)
        posix_spawn_file_actions_addclose(&actions, pipeFDs[0])
        posix_spawn_file_actions_addclose(&actions, pipeFDs[1])

        var attr: posix_spawnattr_t?
        if asRoot {
            guard posix_spawnattr_init(&attr) == 0 else {
                close(pipeFDs[0]); close(pipeFDs[1])
                throw TrollStoreError.spawnSetup("attr init")
            }
        }
        defer { if asRoot { posix_spawnattr_destroy(&attr) } }

        if asRoot {
            guard _set_persona(&attr, POSIX_SPAWN_PERSONA_SUPERVISOR, POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE) == 0,
                  _set_persona_uid(&attr, 0) == 0,
                  _set_persona_gid(&attr, 0) == 0 else {
                close(pipeFDs[0]); close(pipeFDs[1])
                throw TrollStoreError.spawnSetup("persona override")
            }
        }

        let argv = [(path as NSString).lastPathComponent] + args
        let cArgs = argv.map { strdup($0) } + [nil]
        defer { for case let arg? in cArgs { free(arg) } }

        var pid: pid_t = 0
        let spawnError: Int32
        if asRoot {
            spawnError = posix_spawn(&pid, path, &actions, &attr, cArgs, nil)
        } else {
            spawnError = posix_spawn(&pid, path, &actions, nil, cArgs, nil)
        }
        close(pipeFDs[1])
        guard spawnError == 0 else {
            close(pipeFDs[0])
            throw TrollStoreError.spawnFailed(spawnError)
        }

        return await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                var output = Data()
                var buffer = [UInt8](repeating: 0, count: 4096)
                while true {
                    let count = read(pipeFDs[0], &buffer, buffer.count)
                    if count > 0 {
                        output.append(contentsOf: buffer[0..<count])
                    } else if count == 0 {
                        break
                    } else if errno != EINTR {
                        break
                    }
                }
                close(pipeFDs[0])
                var status: Int32 = 0
                waitpid(pid, &status, 0)
                continuation.resume(returning: output)
            }
        }
    }

    /// posix_spawn a helper as root, the way TrollApps does.
    private static func spawn(_ path: String, _ args: [String], asRoot: Bool) async throws {
        let argv = [(path as NSString).lastPathComponent] + args
        let cArgs = argv.map { strdup($0) } + [nil]
        defer { for case let arg? in cArgs { free(arg) } }

        var attr: posix_spawnattr_t?
        guard posix_spawnattr_init(&attr) == 0 else { throw TrollStoreError.spawnSetup("attr init") }
        defer { posix_spawnattr_destroy(&attr) }

        if asRoot {
            guard _set_persona(&attr, POSIX_SPAWN_PERSONA_SUPERVISOR, POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE) == 0,
                  _set_persona_uid(&attr, 0) == 0,
                  _set_persona_gid(&attr, 0) == 0 else {
                throw TrollStoreError.spawnSetup("persona override")
            }
        }

        var actions: posix_spawn_file_actions_t?
        guard posix_spawn_file_actions_init(&actions) == 0 else { throw TrollStoreError.spawnSetup("actions init") }
        defer { posix_spawn_file_actions_destroy(&actions) }

        var pid: pid_t = 0
        let spawnError = posix_spawn(&pid, path, &actions, &attr, cArgs, nil)
        guard spawnError == 0 else { throw TrollStoreError.spawnFailed(spawnError) }

        /*
         The helper runs for seconds at least (it signs and copies the whole app), so the
         wait goes on a dispatch queue of its own instead of blocking a Swift concurrency
         thread. It always exits, so a single wait is enough.
         */
        let status: Int32 = await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                var status: Int32 = 0
                var waited: pid_t
                repeat {
                    waited = waitpid(pid, &status, 0)
                } while waited == -1 && errno == EINTR
                continuation.resume(returning: waited == pid ? status : -1)
            }
        }

        // the wait status, decoded by hand (WIFEXITED/WEXITSTATUS are C macros)
        guard status != -1, (status & 0x7f) == 0 else { throw TrollStoreError.helperFailed(-1) }
        let exitStatus = (status >> 8) & 0xff
        guard exitStatus == 0 else { throw TrollStoreError.helperFailed(exitStatus) }
    }
}
