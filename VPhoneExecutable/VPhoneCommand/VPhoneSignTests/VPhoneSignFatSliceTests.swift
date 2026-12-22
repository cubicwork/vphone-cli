//
//  VPhoneSignFatSliceTests.swift
//  vphone-cli
//
//  Created by Phineas Guo on 2026/11/01.
//

import Foundation
import MachO
import Testing
@testable import VPhoneSign

@Suite("Preserved slices in universal binaries")
struct VPhoneSignFatSliceTests {
    /// A preserved slice kind, in each position of a two-slice fat file.
    struct Case: CustomTestStringConvertible, Sendable {
        let name: String
        let cpuType: Int32
        let preservedFirst: Bool
        var testDescription: String { "\(name), \(preservedFirst ? "first" : "last")" }
        var image: Data { VPhoneSignFatSliceTests.preservedImage(cpuType) }
    }

    static let preservedCPUTypes = [CPU_TYPE_ARM, CPU_TYPE_ARM64_32, CPU_TYPE_X86, CPU_TYPE_X86_64]

    static let cases = preservedCPUTypes.flatMap { cpu in
        let name = switch cpu {
        case CPU_TYPE_ARM: "armv7"
        case CPU_TYPE_ARM64_32: "arm64_32"
        case CPU_TYPE_X86: "i386"
        default: "x86_64"
        }
        return [false, true].map { Case(name: name, cpuType: cpu, preservedFirst: $0) }
    }

    @Test(arguments: VPhoneSignFatSliceTests.cases, [VPhoneSignOptions.Style.ldid, .appleAdHoc])
    func `mixed files sign arm64 and preserve the other slice`(
        slice: Case,
        style: VPhoneSignOptions.Style,
    ) throws {
        let arm64 = try Data(contentsOf: VPhoneSignFixtures.url("hello-arm64"))
        let legacy = slice.image
        let images = slice.preservedFirst ? [legacy, arm64] : [arm64, legacy]
        let input = Self.fat(images)
        let options = VPhoneSignOptions(identifier: "mixed", mergesExisting: true, style: style)

        let signed = try VPhoneSigner.sign(input, options: options)
        // lipo independently checks the table and extracts both slices.
        let directory = try VPhoneSignFixtures.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("mixed")
        let extracted = directory.appendingPathComponent("arm64")
        let preserved = directory.appendingPathComponent(slice.name)
        try signed.write(to: file)
        let info = try VPhoneSignFixtures.run(URL(fileURLWithPath: "/usr/bin/lipo"), ["-archs", file.path])
        #expect(info.status == 0, "\(info.error)")
        let expectedArchitectures = slice.preservedFirst ? "\(slice.name) arm64" : "arm64 \(slice.name)"
        #expect(String(decoding: info.out, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines) == expectedArchitectures)
        let extract = try VPhoneSignFixtures.run(
            URL(fileURLWithPath: "/usr/bin/lipo"),
            [file.path, "-thin", "arm64", "-output", extracted.path],
        )
        #expect(extract.status == 0, "\(extract.error)")
        #expect(try Data(contentsOf: extracted) == VPhoneSigner.sign(arm64, options: options))
        let extractLegacy = try VPhoneSignFixtures.run(
            URL(fileURLWithPath: "/usr/bin/lipo"),
            [file.path, "-thin", slice.name, "-output", preserved.path],
        )
        #expect(extractLegacy.status == 0, "\(extractLegacy.error)")
        #expect(try Data(contentsOf: preserved) == legacy)
        #expect(try VPhoneSignBlobs(fileAt: extracted).slices[0][0] != nil)
        #expect(try VPhoneSigner.identifier(in: signed) == "mixed")
        #expect(try VPhoneSigner.sign(signed, options: options) == signed)
    }

    @Test(arguments: VPhoneSignFatSliceTests.preservedCPUTypes)
    func `thin and fat files without arm64 are refused`(cpuType: Int32) throws {
        let legacy = Self.preservedImage(cpuType)
        for input in [legacy, Self.fat([legacy])] {
            Self.expectUnsupported(input)
        }
    }

    @Test
    func `only an empty Intel resource bundle can be preserved in the declared bundle pass`() throws {
        let header = MemoryLayout<mach_header_64>.size
        let segment = MemoryLayout<segment_command_64>.size
        let section = MemoryLayout<section_64>.size
        let code = header + segment
        let constants = code + section
        let linkedit = constants + section
        let payload = linkedit + segment
        var stub = Data(count: payload + 16)
        stub.storeLittleEndian(MH_MAGIC_64, at: 0)
        stub.storeLittleEndian(CPU_TYPE_X86_64, at: 4)
        stub.storeLittleEndian(UInt32(CPU_SUBTYPE_X86_64_ALL), at: 8)
        stub.storeLittleEndian(UInt32(MH_BUNDLE), at: 12)
        stub.storeLittleEndian(UInt32(2), at: 16)
        stub.storeLittleEndian(UInt32(payload - header), at: 20)
        for (start, name) in [(header + 8, "__TEXT"), (code, "__text"), (constants, "__const"), (linkedit + 8, "__LINKEDIT")] {
            stub.replaceSubrange(start ..< start + name.utf8.count, with: name.utf8)
        }
        for start in [header, linkedit] {
            stub.storeLittleEndian(UInt32(LC_SEGMENT_64), at: start)
        }
        stub.storeLittleEndian(UInt32(linkedit - header), at: header + 4)
        stub.storeLittleEndian(UInt64(payload + 8), at: header + 48)
        stub.storeLittleEndian(UInt32(2), at: header + 64)
        stub.storeLittleEndian(UInt32(payload), at: code + 48)
        stub.storeLittleEndian(UInt64(8), at: constants + 40)
        stub.storeLittleEndian(UInt32(payload), at: constants + 48)
        stub.storeLittleEndian(UInt32(segment), at: linkedit + 4)
        stub.storeLittleEndian(UInt64(payload + 8), at: linkedit + 40)
        stub.storeLittleEndian(UInt64(8), at: linkedit + 48)

        for input in [stub, Self.fat([stub])] {
            #expect(VPhoneSigner.isEmptyIntelResourceBundle(in: input))
            #expect(VPhoneSigner.isEmptyIntelResourceBundle(in: (Data([0]) + input).dropFirst()))
            #expect(!VPhoneSigner.isLooseSigningResource(in: input))
            #expect(!VPhoneSigner.isEmptyIntelResourceBundle(in: input.dropLast()))
            Self.expectUnsupported(input)
        }
        let arm = try Data(contentsOf: VPhoneSignFixtures.url("hello-arm64"))
        #expect(!VPhoneSigner.isEmptyIntelResourceBundle(in: Self.fat([stub, arm])))
        for (offset, value): (Int, UInt32) in [
            (4, UInt32(CPU_TYPE_ARM64)), (12, UInt32(MH_EXECUTE)), (12, UInt32(MH_DYLIB)),
            (header + 4, 0), (header + 64, .max), (code + 40, 1), (constants + 40, 9), (constants + 64, 0x400),
            (linkedit + 60, UInt32(VM_PROT_EXECUTE)), (linkedit + 48, .max),
        ] {
            var invalid = stub
            invalid.storeLittleEndian(value, at: offset)
            #expect(!VPhoneSigner.isEmptyIntelResourceBundle(in: invalid))
            #expect(!VPhoneSigner.isEmptyIntelResourceBundle(in: Self.fat([invalid])))
        }
        for index in [8, 12, 16, 20, 24] {
            var invalid = Self.fat([stub])
            invalid[index] = 0xFF
            #expect(!VPhoneSigner.isEmptyIntelResourceBundle(in: invalid))
        }
    }

    @Test
    func `only complete universal static libraries are skipped by the guest scan`() throws {
        // A symbol-free ar member, with an odd-sized payload and its padding byte.
        let member = Data("sample.o/       0           0     0     100644  3         `\nabc\n".utf8)
        let archive = Data("!<arch>\n".utf8) + member
        let input = Self.universalLibrary(archive, archive)
        #expect(VPhoneSigner.isLooseSigningResource(in: input))
        #expect(VPhoneSigner.isUniversalStaticArchive(in: input))
        #expect(VPhoneSigner.isUniversalStaticArchive(in: (Data([0]) + input).dropFirst()))
        // Explicit signing still rejects archives, including declared executables.
        #expect(throws: VPhoneSignError.self) {
            try VPhoneSigner.sign(input, options: .init(identifier: "archive"))
        }

        let arm64 = try Data(contentsOf: VPhoneSignFixtures.url("hello-arm64"))
        let legacy = Self.preservedImage(CPU_TYPE_ARM)
        for other in [arm64, archive.dropLast(2), Data("!<arch>\n".utf8), Data()] {
            #expect(!VPhoneSigner.isUniversalStaticArchive(in: Self.universalLibrary(archive, other)))
        }
        #expect(!VPhoneSigner.isUniversalStaticArchive(in: Self.universalLibrary(legacy, archive)))
        #expect(!VPhoneSigner.isUniversalStaticArchive(in: Self.fat([legacy, arm64])))
        #expect(!VPhoneSigner.isUniversalStaticArchive(in: arm64))
        for length in [0, 7, 8, 47, input.count - 1] {
            #expect(!VPhoneSigner.isUniversalStaticArchive(in: input.prefix(length)))
        }
        for (offset, value): (Int, UInt32) in [(4, 0), (4, .max), (16, 8), (36, 48), (40, .max), (44, 31)] {
            var malformed = input
            malformed.replaceSubrange(offset ..< offset + 4, with: Self.bigEndianBytes(value))
            #expect(!VPhoneSigner.isUniversalStaticArchive(in: malformed))
        }
    }

    @Test
    func `a fat file mixing only armv7 and arm64_32 slices is refused`() {
        Self.expectUnsupported(Self.fat([Self.preservedImage(CPU_TYPE_ARM), Self.preservedImage(CPU_TYPE_ARM64_32)]))
    }

    @Test
    func `a 32-bit PowerPC slice in a fat file is refused as unsupported`() throws {
        let arm64 = try Data(contentsOf: VPhoneSignFixtures.url("hello-arm64"))
        Self.expectUnsupported(Self.fat([Self.preservedImage(CPU_TYPE_POWERPC), arm64]))
    }

    @Test(arguments: VPhoneSignFatSliceTests.preservedCPUTypes)
    func `an out of bounds preserved slice is still refused`(cpuType: Int32) throws {
        let arm64 = try Data(contentsOf: VPhoneSignFixtures.url("hello-arm64"))
        var input = Self.fat([Self.preservedImage(cpuType), arm64])
        // First fat_arch.size, deliberately extending beyond the whole file.
        input.replaceSubrange(20 ..< 24, with: [0xFF, 0xFF, 0xFF, 0xFF])
        #expect(throws: VPhoneSignError.self) {
            try VPhoneSigner.sign(input, options: .init(identifier: "bad"))
        }
    }

    @Test(arguments: VPhoneSignFatSliceTests.preservedCPUTypes)
    func `unknown and inconsistent preserved headers are refused`(cpuType: Int32) throws {
        let arm64 = try Data(contentsOf: VPhoneSignFixtures.url("hello-arm64"))
        let legacy = Self.preservedImage(cpuType)
        var wrongCPU = legacy
        wrongCPU.storeLittleEndian(UInt32(CPU_TYPE_POWERPC), at: 4)
        var wrongMagic = legacy
        wrongMagic.storeLittleEndian(cpuType == CPU_TYPE_X86_64 ? MH_MAGIC : MH_MAGIC_64, at: 0)
        var badCommands = legacy
        badCommands.storeLittleEndian(UInt32.max, at: 20)
        for image in [Data(legacy.prefix(12)), wrongCPU, wrongMagic, badCommands] {
            var input = Self.fat([image, arm64])
            // The container claims the legacy cputype even when the embedded header does not.
            input.replaceSubrange(8 ..< 12, with: Self.bigEndianBytes(UInt32(bitPattern: cpuType)))
            #expect(throws: VPhoneSignError.self) {
                try VPhoneSigner.sign(input, options: .init(identifier: "bad"))
            }
        }
        // The container and the embedded header disagree about the subtype.
        var subtypeMismatch = Self.fat([legacy, arm64])
        subtypeMismatch.replaceSubrange(12 ..< 16, with: Self.bigEndianBytes(0x7F))
        #expect(throws: VPhoneSignError.self) {
            try VPhoneSigner.sign(subtypeMismatch, options: .init(identifier: "bad"))
        }
    }

    /// Signing `input` fails with `unsupportedSlice` and nothing else.
    static func expectUnsupported(_ input: Data) {
        do {
            _ = try VPhoneSigner.sign(input, options: .init(identifier: "legacy"))
            Issue.record("signing succeeded")
        } catch let error as VPhoneSignError {
            if case .unsupportedSlice = error { return }
            Issue.record("expected unsupportedSlice, got \(error)")
        } catch {
            Issue.record("unexpected error \(error)")
        }
    }

    // MARK: - Container fixtures

    private static func universalLibrary(_ arm: Data, _ arm64: Data) -> Data {
        var header = Data()
        for field: UInt32 in [
            FAT_MAGIC, 2,
            UInt32(CPU_TYPE_ARM), UInt32(CPU_SUBTYPE_ARM_V7), 48, UInt32(arm.count), 2,
            UInt32(CPU_TYPE_ARM64), 0, UInt32(48 + arm.count), UInt32(arm64.count), 2,
        ] {
            header.appendBigEndian(field)
        }
        return header + arm + arm64
    }

    /// A synthetic image with an opaque old signature to
    /// preserve. It is never signed or executed; the retained arm64 is a real
    /// fixture.
    static func preservedImage(_ cpuType: Int32) -> Data {
        let subtype: UInt32 = switch cpuType {
        case CPU_TYPE_ARM: UInt32(CPU_SUBTYPE_ARM_V7)
        case CPU_TYPE_ARM64_32: UInt32(CPU_SUBTYPE_ARM64_32_V8)
        case CPU_TYPE_X86_64: UInt32(CPU_SUBTYPE_X86_64_ALL)
        default: UInt32(CPU_SUBTYPE_X86_ALL)
        }
        let is64 = cpuType == CPU_TYPE_X86_64
        let magic = is64 ? MH_MAGIC_64 : MH_MAGIC
        var image = Data()
        for word: UInt32 in [magic, UInt32(bitPattern: cpuType), subtype, UInt32(MH_BUNDLE), 1, 16, 0] {
            withUnsafeBytes(of: word.littleEndian) { image.append(contentsOf: $0) }
        }
        if is64 { image.append(Data(count: 4)) } // mach_header_64.reserved
        let signatureOffset = UInt32(image.count + 16)
        for word: UInt32 in [UInt32(LC_CODE_SIGNATURE), 16, signatureOffset, 12] {
            withUnsafeBytes(of: word.littleEndian) { image.append(contentsOf: $0) }
        }
        image.append(Data("oldSignature".utf8))
        return image
    }

    private static func bigEndianBytes(_ word: UInt32) -> [UInt8] {
        withUnsafeBytes(of: word.bigEndian) { Array($0) }
    }

    static func fat(_ images: [Data]) -> Data {
        var header = Data()
        header.appendBigEndian(FAT_MAGIC)
        header.appendBigEndian(UInt32(images.count))
        var body = Data()
        let headerSize = 8 + images.count * MemoryLayout<fat_arch>.size
        for image in images {
            let cpu: UInt32 = image.littleEndianValue(at: 4)
            // 64-bit slices are page aligned to 16 KiB, 32-bit-header ones to 4 KiB.
            let alignment: UInt32 = cpu & UInt32(CPU_ARCH_ABI64) != 0 ? 14 : 12
            let offset = (headerSize + body.count).aligned(to: 1 << Int(alignment))
            body.append(Data(count: offset - headerSize - body.count))
            body.append(image)
            let subtype: UInt32 = image.littleEndianValue(at: 8)
            for field in [cpu, subtype, UInt32(offset), UInt32(image.count), alignment] {
                header.appendBigEndian(field)
            }
        }
        return header + body
    }
}
