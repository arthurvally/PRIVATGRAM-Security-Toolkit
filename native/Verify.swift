import Foundation
import CryptoKit

// Test-only CryptoKit backend. Only accepts frames validated by verify_native.py.
enum FrameError: Error { case malformed }

func hex(_ s: String) throws -> Data {
    let raw = Array(s.utf8)
    guard raw.count % 2 == 0 else { throw FrameError.malformed }
    var out = Data()
    out.reserveCapacity(raw.count / 2)
    for i in stride(from: 0, to: raw.count, by: 2) {
        guard let b = UInt8(String(decoding: raw[i...i+1], as: UTF8.self), radix: 16)
        else { throw FrameError.malformed }
        out.append(b)
    }
    return out
}

func verify(_ f: [String]) throws -> Bool {
    if f.count == 7 && f[1] == "hkdf-sha256" && f[2] == "derive" {
        let expected = try hex(f[6])
        guard (1...8160).contains(expected.count) else { throw FrameError.malformed }
        let ikm = try hex(f[3]), salt = try hex(f[4]), info = try hex(f[5])
        let derived = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: ikm),
            salt: salt, info: info, outputByteCount: expected.count)
        return derived.withUnsafeBytes { Data($0) } == expected
    }
    guard f.count == 9 && f[1] == "aes-256-gcm" &&
        (f[2] == "roundtrip" || f[2] == "reject") else { throw FrameError.malformed }
    let key = SymmetricKey(data: try hex(f[3]))
    let nonce = try AES.GCM.Nonce(data: hex(f[4]))
    let aad = try hex(f[5]), ciphertext = try hex(f[6]), tag = try hex(f[7])
    let plaintext = try hex(f[8])
    let reject = f[2] == "reject"
    if !reject {
        let sealed = try AES.GCM.seal(plaintext, using: key, nonce: nonce, authenticating: aad)
        if sealed.ciphertext != ciphertext || sealed.tag != tag { return false }
    }
    let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
    do {
        let actual = try AES.GCM.open(box, using: key, authenticating: aad)
        return !reject && actual == plaintext
    } catch CryptoKitError.authenticationFailure {
        return reject
    }
}

while let line = readLine() {
    let fields = line.split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
    let result = try verify(fields)
    print("\(fields[0])\t\(result ? "PASS" : "FAIL")")
}
