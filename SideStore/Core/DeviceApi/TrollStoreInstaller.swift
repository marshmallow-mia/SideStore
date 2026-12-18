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
    /// TrollStore keeps its helper inside the app bundle it installed; find it without private APIs.
    static func helperURL() -> URL? {
        let base = "/private/var/containers/Bundle/Application"
        guard let entries = try? FileManager.default.contentsOfDirectory(atPath: base) else { return nil }
        for entry in entries {
            let candidate = base + "/" + entry + "/TrollStore.app/trollstorehelper"
            if FileManager.default.isExecutableFile(atPath: candidate) {
                return URL(fileURLWithPath: candidate)
            }
        }
        return nil
    }

    static var isAvailable: Bool { helperURL() != nil }

    /// Installs the IPA at `ipaURL`; returns when TrollStore's helper has finished.
    static func install(ipaURL: URL) async throws {
        guard let helper = helperURL() else { throw TrollStoreError.notInstalled }
        try await spawnRoot(helper.path, ["install", ipaURL.path])
    }

    /// posix_spawn the helper as root, the way TrollApps does.
    private static func spawnRoot(_ path: String, _ args: [String]) async throws {
        let argv = [(path as NSString).lastPathComponent] + args
        let cArgs = argv.map { strdup($0) } + [nil]
        defer { for case let arg? in cArgs { free(arg) } }

        var attr: posix_spawnattr_t?
        guard posix_spawnattr_init(&attr) == 0 else { throw TrollStoreError.spawnSetup("attr init") }
        defer { posix_spawnattr_destroy(&attr) }
        guard _set_persona(&attr, POSIX_SPAWN_PERSONA_SUPERVISOR, POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE) == 0,
              _set_persona_uid(&attr, 0) == 0,
              _set_persona_gid(&attr, 0) == 0 else {
            throw TrollStoreError.spawnSetup("persona override")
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
