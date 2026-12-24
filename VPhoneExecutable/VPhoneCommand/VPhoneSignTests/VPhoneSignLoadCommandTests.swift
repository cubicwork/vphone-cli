import Foundation
import MachO
import Testing
@testable import VPhoneSign

@Suite("LC_LOAD_DYLIB alignment")
struct VPhoneSignLoadCommandTests {
    @Test
    func `only loose objects and macOS Intel tools are skipped`() throws {
        let header = MemoryLayout<mach_header_64>.size
        let segment = MemoryLayout<segment_command_64>.size
        let build = header + segment
        var tool = Data(count: build + MemoryLayout<build_version_command>.size)
        tool.storeLittleEndian(MH_MAGIC_64, at: 0)
        tool.storeLittleEndian(CPU_TYPE_X86_64, at: 4)
        tool.storeLittleEndian(UInt32(MH_EXECUTE), at: 12)
        tool.storeLittleEndian(UInt32(2), at: 16)
        tool.storeLittleEndian(UInt32(tool.count - header), at: 20)
        tool.storeLittleEndian(UInt32(LC_SEGMENT_64), at: header)
        tool.storeLittleEndian(UInt32(segment), at: header + 4)
        tool.storeLittleEndian(UInt32(LC_BUILD_VERSION), at: build)
        tool.storeLittleEndian(UInt32(tool.count - build), at: build + 4)
        tool.storeLittleEndian(UInt32(PLATFORM_MACOS), at: build + 8)

        var legacy = Data(tool.prefix(build + MemoryLayout<version_min_command>.size))
        legacy.storeLittleEndian(UInt32(legacy.count - header), at: 20)
        legacy.storeLittleEndian(UInt32(LC_VERSION_MIN_MACOSX), at: build)
        legacy.storeLittleEndian(UInt32(legacy.count - build), at: build + 4)
        legacy.storeLittleEndian(UInt32(0x000A0900), at: build + 8)
        var simulator = tool
        simulator.storeLittleEndian(UInt32(PLATFORM_IOSSIMULATOR), at: build + 8)
        var arm = tool
        arm.storeLittleEndian(CPU_TYPE_ARM64, at: 4)
        var object = arm
        object.storeLittleEndian(UInt32(MH_OBJECT), at: 12)
        object.storeLittleEndian(UInt32(PLATFORM_IOS), at: build + 8)
        for input in [tool, legacy, object] {
            #expect(VPhoneSigner.isLooseSigningResource(in: input))
            #expect(VPhoneSigner.isLooseSigningResource(in: (Data([0]) + input).dropFirst()))
            #expect(!VPhoneSigner.isLooseSigningResource(in: input.dropLast()))
            #expect(throws: VPhoneSignError.self) {
                try VPhoneSigner.sign(input, options: .init(identifier: "main"))
            }
        }
        var malformed = tool
        malformed.storeLittleEndian(UInt32.max, at: build + 20)
        var library = tool
        library.storeLittleEndian(UInt32(MH_DYLIB), at: 12)
        var named = object
        named[header + 8] = 65
        var oversized = tool
        oversized.storeLittleEndian(UInt32(LC_VERSION_MIN_MACOSX), at: build)
        var mixed = legacy + tool[build...]
        mixed.storeLittleEndian(UInt32(3), at: 16)
        mixed.storeLittleEndian(UInt32(mixed.count - header), at: 20)
        var mobile = legacy
        mobile.storeLittleEndian(UInt32(LC_VERSION_MIN_IPHONEOS), at: build)
        for input in [arm, simulator, malformed, library, named, oversized, mixed, mobile] {
            #expect(!VPhoneSigner.isLooseSigningResource(in: input))
        }
    }

    @Test
    func `only short zero padding inside linkedit may follow a signature`() throws {
        let data = try Data(contentsOf: VPhoneSignFixtures.url("hello-dylib"))
        let options = VPhoneSignOptions(identifier: "padded", mergesExisting: true)
        let signed = try VPhoneSigner.sign(data, options: options)
        let parsed = try VPhoneMachOImage(file: signed, range: 0 ..< signed.count)
        let linkedit = try #require(parsed.segments.first { $0.name == "__LINKEDIT" })
        let signature = try #require(parsed.signature)
        let fileSize = MemoryLayout<mach_header_64>.size + linkedit.commandOffset + 48
        func padded(_ count: Int) -> Data {
            var result = signed + Data(count: count)
            result.storeLittleEndian(linkedit.fileSize + UInt64(count), at: fileSize)
            return result
        }
        for count in 1 ... 26 {
            let input = padded(count)
            #expect(try VPhoneSigner.sign(input, options: options) == signed)
            #expect(try VPhoneSigner.identifier(in: input) == "padded")
            #expect(VPhoneSigner.needsAdHocLibraryResign(in: input))
        }
        var dirty = padded(22)
        dirty[signed.count] = 1
        var invalidBlob = padded(16)
        invalidBlob[signature.dataOffset] = 0
        for input in [dirty, padded(27), padded(32), invalidBlob, signed + Data(count: 16)] {
            #expect(throws: VPhoneSignError.self) {
                try VPhoneSigner.sign(input, options: options)
            }
            #expect(!VPhoneSigner.needsAdHocLibraryResign(in: input))
        }
    }

    @Test
    func `one absent reservation byte requires a complete dylib signature and matching linkedit end`() throws {
        let data = try Data(contentsOf: VPhoneSignFixtures.url("hello-dylib"))
        let options = VPhoneSignOptions(identifier: "short", mergesExisting: true)
        let signed = try VPhoneSigner.sign(data, options: options)
        let parsed = try VPhoneMachOImage(file: signed, range: 0 ..< signed.count)
        let linkedit = try #require(parsed.segments.first { $0.name == "__LINKEDIT" })
        let signature = try #require(parsed.signature)
        let header = MemoryLayout<mach_header_64>.size
        let sizeField = header + signature.commandOffset + 12
        let linkeditSize = header + linkedit.commandOffset + 48
        var short = signed + Data(count: 15)
        short.storeLittleEndian(UInt32(signature.dataSize + 16), at: sizeField)
        short.storeLittleEndian(linkedit.fileSize + 16, at: linkeditSize)
        #expect(try VPhoneSigner.sign(short, options: options) == signed)
        #expect(try VPhoneSigner.identifier(in: short) == "short")
        #expect(VPhoneSigner.needsAdHocLibraryResign(in: short))
        var dirty = short
        dirty[dirty.count - 1] = 1
        var badLength = short
        badLength.storeLittleEndian(UInt32(signature.dataSize + 16).bigEndian, at: signature.dataOffset + 4)
        var mismatched = short
        mismatched.storeLittleEndian(linkedit.fileSize + 15, at: linkeditSize)
        var missingSignature = short
        missingSignature.storeLittleEndian(UInt32(0), at: header + signature.commandOffset)
        var executable = short
        executable.storeLittleEndian(UInt32(MH_EXECUTE), at: 12)
        for input in [dirty, badLength, mismatched, missingSignature, executable, Data(short.dropLast())] {
            #expect(throws: VPhoneSignError.self) {
                try VPhoneSigner.sign(input, options: options)
            }
        }
    }

    // Grow the existing dependency into header padding, keeping all section
    // offsets fixed. The following commands immediately follow the declared size.
    private func fixture(size: Int) throws -> (data: Data, start: Int) {
        let source = try Data(contentsOf: VPhoneSignFixtures.url("hello-dylib"))
        var data = try VPhoneSigner.sign(source, options: .init(identifier: "hello-dylib", style: .ldid))
        let image = try VPhoneMachOImage(file: data, range: 0 ..< data.count)
        let load = try #require(image.commands.first { $0.command == UInt32(LC_LOAD_DYLIB) })
        let header = MemoryLayout<mach_header_64>.size
        let start = header + load.offset
        let end = header + image.commandsSize
        let growth = size - load.size
        try #require(growth >= 0 && data[end ..< end + growth].allSatisfy { $0 == 0 })
        data.replaceSubrange(
            (start + load.size) ..< (end + growth),
            with: Data(count: growth) + data[(start + load.size) ..< end],
        )
        data.storeLittleEndian(UInt32(size), at: start + 4)
        data.storeLittleEndian(UInt32(image.commandsSize + growth), at: 20)
        return (data, start)
    }

    @Test(arguments: [VPhoneSignOptions.Style.ldid, .appleAdHoc])
    func `a 100-byte dependency signs exactly like a 104-byte dependency`(style: VPhoneSignOptions.Style) throws {
        let input = try fixture(size: 100)
        let reference = try fixture(size: 104)
        let options = VPhoneSignOptions(identifier: "aligned", style: style)
        let signed = try VPhoneSigner.sign(input.data, options: options)
        #expect(signed == (try VPhoneSigner.sign(reference.data, options: options)))
        #expect(try VPhoneSigner.sign(signed, options: options) == signed)
        #expect(try VPhoneSigner.identifier(in: signed) == "aligned")
        if style == .appleAdHoc {
            let directory = try VPhoneSignFixtures.temporaryDirectory()
            defer { try? FileManager.default.removeItem(at: directory) }
            let output = directory.appendingPathComponent("aligned.dylib")
            try signed.write(to: output)
            let result = try VPhoneSignFixtures.run(
                URL(fileURLWithPath: "/usr/bin/codesign"), ["--verify", "--strict", output.path],
            )
            #expect(result.status == 0, "\(result.error)")
        }
    }

    @Test
    func `library inspection follows unaligned input offsets even in a Data slice`() throws {
        let input = try fixture(size: 100)
        #expect(VPhoneSigner.needsAdHocLibraryResign(in: try fixture(size: 104).data))
        let padded = Data(count: 7) + input.data
        #expect(VPhoneSigner.needsAdHocLibraryResign(in: padded[7...]))
    }

    @Test
    func `repairing ARM64 in a universal library preserves the Intel slice`() throws {
        let intel = VPhoneSignFatSliceTests.preservedImage(CPU_TYPE_X86_64)
        let input = VPhoneSignFatSliceTests.fat([intel, try fixture(size: 100).data])
        let reference = VPhoneSignFatSliceTests.fat([intel, try fixture(size: 104).data])
        let options = VPhoneSignOptions(identifier: "universal")
        #expect(VPhoneSigner.needsAdHocLibraryResign(in: input))
        #expect(try VPhoneSigner.sign(input, options: options) == VPhoneSigner.sign(reference, options: options))
    }

    @Test
    func `only bounded four-byte-aligned dependencies with terminated paths are repaired`() throws {
        let (input, start) = try fixture(size: 100)
        var other = input
        other.storeLittleEndian(UInt32(LC_ID_DYLIB), at: start)
        var badOffset = input
        badOffset.storeLittleEndian(UInt32(100), at: start + 8)
        var missingTerminator = input
        missingTerminator.replaceSubrange(start + 24 ..< start + 100, with: Data(repeating: 65, count: 76))
        var empty = input
        empty[start + 24] = 0
        var nonzeroTail = input
        nonzeroTail[start + 99] = 1
        var overrun = input
        overrun.storeLittleEndian(UInt32.max - 3, at: start + 4)
        for data in [other, badOffset, missingTerminator, empty, nonzeroTail, overrun, try fixture(size: 99).data] {
            #expect(throws: VPhoneSignError.self) {
                try VPhoneSigner.sign(data, options: .init(identifier: "invalid"))
            }
            #expect(!VPhoneSigner.needsAdHocLibraryResign(in: data))
        }
    }

    @Test
    func `a path ending at the original boundary is retained with four zero bytes`() throws {
        var (input, start) = try fixture(size: 100)
        let path = Data(("/" + String(repeating: "a", count: 68) + ".dylib\0").utf8)
        try #require(path.count == 76)
        input.replaceSubrange(start + 24 ..< start + 100, with: path)
        let signed = try VPhoneSigner.sign(input, options: .init(identifier: "long-name"))
        #expect(signed.littleEndianValue(at: start + 4) as UInt32 == 104)
        #expect(signed[start + 24 ..< start + 104] == path + Data(count: 4))
    }

    @Test(arguments: [true, false])
    func `padding cannot overwrite a section or occupied slack`(sectionAtEnd: Bool) throws {
        var data = try fixture(size: 100).data
        let end = MemoryLayout<mach_header_64>.size + Int(data.littleEndianValue(at: 20) as UInt32)
        if sectionAtEnd {
            let image = try VPhoneMachOImage(file: data, range: 0 ..< data.count)
            let text = try #require(image.segments.first { $0.name == "__TEXT" })
            let section = MemoryLayout<mach_header_64>.size + text.commandOffset + MemoryLayout<segment_command_64>.size
            data.storeLittleEndian(UInt32(end), at: section + 48)
        } else {
            data[end] = 0xA5
        }
        let directory = try VPhoneSignFixtures.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("occupied.dylib")
        try data.write(to: file)
        do {
            try VPhoneSigner.sign(fileAt: file, options: .init(identifier: "occupied"))
            Issue.record("signing overwrote occupied bytes")
        } catch let error as VPhoneSignError {
            guard case .noRoom = error else { throw error }
        }
        #expect(try Data(contentsOf: file) == data)
    }
}
