package com.example.core.pe

import com.example.core.memory.VirtualMemory

/**
 * From-scratch PE32 / PE32+ executable parser and virtual memory image mapper.
 *
 * Parses DOS MZ header, NT signature, COFF header, Optional header, Data Directories,
 * Section Table, Import Directory (ILT/IAT), Export Directory, and Base Relocations,
 * then maps the binary into VirtualMemory and binds Win32 API syscall thunks.
 */
object PeLoader {

    private val DATA_DIR_NAMES = listOf(
        "Export Table",
        "Import Table",
        "Resource Table",
        "Exception Table",
        "Certificate Table",
        "Base Relocation Table",
        "Debug",
        "Architecture",
        "Global Ptr",
        "TLS Table",
        "Load Config Table",
        "Bound Import",
        "IAT",
        "Delay Import Descriptor",
        "CLR Runtime Header",
        "Reserved"
    )

    class PeFormatException(message: String) : RuntimeException(message)

    fun parse(fileName: String, bytes: ByteArray): ParsedPeFile {
        if (bytes.size < 64) {
            throw PeFormatException("File too small (${bytes.size} bytes) to be a valid PE executable.")
        }

        val eMagic = u16(bytes, 0)
        if (eMagic != 0x5A4D) { // "MZ"
            throw PeFormatException("Missing MZ DOS signature (found 0x${eMagic.toString(16).uppercase()}).")
        }

        val eLfanew = u32(bytes, 0x3C).toInt()
        if (eLfanew < 0x40 || eLfanew + 24 > bytes.size) {
            throw PeFormatException("Invalid PE header offset e_lfanew=0x${eLfanew.toString(16)}.")
        }

        val peSig = u32(bytes, eLfanew)
        if (peSig != 0x00004550L) { // "PE\0\0"
            throw PeFormatException("Missing PE\\0\\0 signature at 0x${eLfanew.toString(16)}.")
        }

        val coffOffset = eLfanew + 4
        val coffHeader = CoffHeader(
            machine = u16(bytes, coffOffset),
            numberOfSections = u16(bytes, coffOffset + 2),
            timeDateStamp = u32(bytes, coffOffset + 4),
            pointerToSymbolTable = u32(bytes, coffOffset + 8),
            numberOfSymbols = u32(bytes, coffOffset + 12),
            sizeOfOptionalHeader = u16(bytes, coffOffset + 16),
            characteristics = u16(bytes, coffOffset + 18)
        )

        val optOffset = coffOffset + 20
        if (optOffset + 28 > bytes.size) {
            throw PeFormatException("Truncated PE Optional Header.")
        }

        val optMagic = u16(bytes, optOffset)
        val isPe32Plus = when (optMagic) {
            0x010B -> false
            0x020B -> true
            else -> throw PeFormatException("Unsupported Optional Header magic 0x${optMagic.toString(16)}.")
        }

        val dataDirsOffset = if (isPe32Plus) optOffset + 112 else optOffset + 96
        val numRvaAndSizes = if (isPe32Plus) u32(bytes, optOffset + 108) else u32(bytes, optOffset + 92)
        val dirCount = minOf(numRvaAndSizes.toInt(), 16)
        val dataDirs = ArrayList<DataDirectory>(dirCount)
        for (i in 0 until dirCount) {
            val dOff = dataDirsOffset + i * 8
            if (dOff + 8 <= bytes.size) {
                dataDirs.add(
                    DataDirectory(
                        name = DATA_DIR_NAMES.getOrElse(i) { "Dir$i" },
                        virtualAddress = u32(bytes, dOff),
                        size = u32(bytes, dOff + 4)
                    )
                )
            }
        }

        val optionalHeader = if (!isPe32Plus) {
            OptionalHeader(
                magic = optMagic,
                isPe32Plus = false,
                majorLinkerVersion = u8(bytes, optOffset + 2),
                minorLinkerVersion = u8(bytes, optOffset + 3),
                sizeOfCode = u32(bytes, optOffset + 4),
                sizeOfInitializedData = u32(bytes, optOffset + 8),
                sizeOfUninitializedData = u32(bytes, optOffset + 12),
                addressOfEntryPoint = u32(bytes, optOffset + 16),
                baseOfCode = u32(bytes, optOffset + 20),
                imageBase = u32(bytes, optOffset + 28),
                sectionAlignment = u32(bytes, optOffset + 32),
                fileAlignment = u32(bytes, optOffset + 36),
                majorOsVersion = u16(bytes, optOffset + 40),
                minorOsVersion = u16(bytes, optOffset + 42),
                sizeOfImage = u32(bytes, optOffset + 56),
                sizeOfHeaders = u32(bytes, optOffset + 60),
                checkSum = u32(bytes, optOffset + 64),
                subsystem = u16(bytes, optOffset + 68),
                dllCharacteristics = u16(bytes, optOffset + 70),
                sizeOfStackReserve = u32(bytes, optOffset + 72),
                sizeOfStackCommit = u32(bytes, optOffset + 76),
                sizeOfHeapReserve = u32(bytes, optOffset + 80),
                sizeOfHeapCommit = u32(bytes, optOffset + 84),
                numberOfRvaAndSizes = numRvaAndSizes,
                dataDirectories = dataDirs
            )
        } else {
            OptionalHeader(
                magic = optMagic,
                isPe32Plus = true,
                majorLinkerVersion = u8(bytes, optOffset + 2),
                minorLinkerVersion = u8(bytes, optOffset + 3),
                sizeOfCode = u32(bytes, optOffset + 4),
                sizeOfInitializedData = u32(bytes, optOffset + 8),
                sizeOfUninitializedData = u32(bytes, optOffset + 12),
                addressOfEntryPoint = u32(bytes, optOffset + 16),
                baseOfCode = u32(bytes, optOffset + 20),
                imageBase = u64(bytes, optOffset + 24),
                sectionAlignment = u32(bytes, optOffset + 32),
                fileAlignment = u32(bytes, optOffset + 36),
                majorOsVersion = u16(bytes, optOffset + 40),
                minorOsVersion = u16(bytes, optOffset + 42),
                sizeOfImage = u32(bytes, optOffset + 56),
                sizeOfHeaders = u32(bytes, optOffset + 60),
                checkSum = u32(bytes, optOffset + 64),
                subsystem = u16(bytes, optOffset + 68),
                dllCharacteristics = u16(bytes, optOffset + 70),
                sizeOfStackReserve = u64(bytes, optOffset + 72),
                sizeOfStackCommit = u64(bytes, optOffset + 80),
                sizeOfHeapReserve = u64(bytes, optOffset + 88),
                sizeOfHeapCommit = u64(bytes, optOffset + 96),
                numberOfRvaAndSizes = numRvaAndSizes,
                dataDirectories = dataDirs
            )
        }

        val secTableOffset = optOffset + coffHeader.sizeOfOptionalHeader
        val sections = ArrayList<SectionHeader>(coffHeader.numberOfSections)
        for (i in 0 until coffHeader.numberOfSections) {
            val sOff = secTableOffset + i * 40
            if (sOff + 40 > bytes.size) break
            val nameBytes = bytes.copyOfRange(sOff, sOff + 8)
            val nullIdx = nameBytes.indexOf(0)
            val secName = String(nameBytes, 0, if (nullIdx >= 0) nullIdx else 8, Charsets.US_ASCII)
            sections.add(
                SectionHeader(
                    name = secName,
                    virtualSize = u32(bytes, sOff + 8),
                    virtualAddress = u32(bytes, sOff + 12),
                    sizeOfRawData = u32(bytes, sOff + 16),
                    pointerToRawData = u32(bytes, sOff + 20),
                    characteristics = u32(bytes, sOff + 36)
                )
            )
        }

        val imports = parseImports(bytes, optionalHeader, sections)
        val exports = parseExports(bytes, optionalHeader, sections)

        return ParsedPeFile(
            fileName = fileName,
            rawBytes = bytes,
            dosHeader = DosHeader(eMagic, eLfanew),
            coffHeader = coffHeader,
            optionalHeader = optionalHeader,
            sections = sections,
            imports = imports,
            exports = exports
        )
    }

    fun loadIntoMemory(
        parsed: ParsedPeFile,
        memory: VirtualMemory
    ): LoadedPeImage {
        if (parsed.is64Bit) {
            throw PeFormatException(
                "PE32+ (64-bit x64) binaries can be inspected in Memory/PE, while the live CPU executes 32-bit IA-32 PE32 binaries."
            )
        }

        val imageBase = parsed.optionalHeader.imageBase.let {
            if (it == 0L) 0x00400000L else it and 0xFFFFFFFFL
        }
        val sizeOfImage = maxOf(0x2000L, parsed.optionalHeader.sizeOfImage)

        // Map full PE image span
        memory.mapRegion(
            baseAddress = imageBase,
            size = sizeOfImage,
            protection = VirtualMemory.PROT_RWX,
            tag = "PE:${parsed.fileName}"
        )

        // Copy PE headers
        val headerCopySize = minOf(
            parsed.rawBytes.size,
            maxOf(0x400, parsed.optionalHeader.sizeOfHeaders.toInt())
        )
        memory.writeBytes(imageBase, parsed.rawBytes, 0, headerCopySize)

        // Map and copy each section
        for (sec in parsed.sections) {
            val secVa = imageBase + sec.virtualAddress
            val memSize = maxOf(sec.virtualSize, sec.sizeOfRawData).coerceAtLeast(1L)
            var prot = VirtualMemory.PROT_READ
            if (sec.isWritable) prot = prot or VirtualMemory.PROT_WRITE
            if (sec.isExecutable) prot = prot or VirtualMemory.PROT_EXEC

            memory.mapRegion(secVa, memSize, prot or VirtualMemory.PROT_WRITE, "SEC:${sec.name}")

            val rawOff = sec.pointerToRawData.toInt()
            val rawLen = sec.sizeOfRawData.toInt()
            if (rawOff >= 0 && rawLen > 0 && rawOff < parsed.rawBytes.size) {
                val safeLen = minOf(rawLen, parsed.rawBytes.size - rawOff)
                memory.writeBytes(secVa, parsed.rawBytes, rawOff, safeLen)
            }
        }

        // Map stack (1 MB reserved/committed at 0x00100000 .. 0x001FFFFF)
        val stackSize = 0x100000L // 1MB
        val stackBase = 0x00100000L
        memory.mapRegion(stackBase, stackSize, VirtualMemory.PROT_RW, "Stack")
        val stackTop = stackBase + stackSize - 0x1000L

        // Map Syscall Stub Zone (0x70000000 .. 0x70010000)
        val stubZoneBase = 0x70000000L
        memory.mapRegion(stubZoneBase, 0x10000L, VirtualMemory.PROT_RX, "Win32Stubs")

        // Bind IAT entries to synthetic syscall thunk addresses
        val stubToImport = LinkedHashMap<Long, ImportedFunction>()
        val addressLabels = LinkedHashMap<Long, String>()
        var nextStubIndex = 1L

        for (dll in parsed.imports) {
            for (fn in dll.functions) {
                val stubAddr = stubZoneBase + (nextStubIndex * 4L)
                nextStubIndex++
                fn.boundStubAddress = stubAddr
                stubToImport[stubAddr] = fn

                // Write a RET instruction (0xC3) at stubAddr as safety marker
                memory.writeU8(stubAddr, 0xC3)

                // Patch IAT slot in guest memory
                val iatVa = imageBase + fn.iatRva
                memory.writeU32(iatVa, stubAddr.toInt())

                val label = "${dll.dllName}!${fn.displayName}"
                addressLabels[stubAddr] = label
                addressLabels[iatVa] = "IAT:$label"
            }
        }

        // Map TEB (0x7FFDE000), PEB (0x7FFDF000), PEB_LDR_DATA (0x7FFE1000), KUSER_SHARED_DATA (0x7FFE0000)
        val tebAddr = 0x7FFDE000L
        val pebAddr = 0x7FFDF000L
        val ldrAddr = 0x7FFE1000L
        val kuserAddr = 0x7FFE0000L
        memory.mapRegion(tebAddr, 0x1000L, VirtualMemory.PROT_RW, "TEB")
        memory.mapRegion(pebAddr, 0x1000L, VirtualMemory.PROT_RW, "PEB")
        memory.mapRegion(kuserAddr, 0x1000L, VirtualMemory.PROT_READ, "KUSER_SHARED_DATA")
        memory.mapRegion(ldrAddr, 0x1000L, VirtualMemory.PROT_RW, "PEB_LDR_DATA")

        val entryPointVa = imageBase + parsed.optionalHeader.addressOfEntryPoint
        addressLabels[entryPointVa] = "_start"

        // Populate TEB fields (x86 Win32 standard offsets)
        memory.writeU32(tebAddr + 0x00L, 0xFFFFFFFF.toInt()) // SEH chain end
        memory.writeU32(tebAddr + 0x04L, stackTop.toInt())   // StackBase
        memory.writeU32(tebAddr + 0x08L, stackBase.toInt())  // StackLimit
        memory.writeU32(tebAddr + 0x18L, tebAddr.toInt())    // Self pointer
        memory.writeU32(tebAddr + 0x20L, 1004)               // ProcessId
        memory.writeU32(tebAddr + 0x24L, 1008)               // ThreadId
        memory.writeU32(tebAddr + 0x30L, pebAddr.toInt())    // PEB pointer
        memory.writeU32(tebAddr + 0x34L, 0)                  // LastErrorValue

        // Populate KUSER_SHARED_DATA (0x7FFE0000)
        memory.writeU32(kuserAddr + 0x000L, 1)
        memory.writeU32(kuserAddr + 0x004L, 0x0FA00000)      // TickCountMultiplier
        memory.writeWString(kuserAddr + 0x030L, "C:\\Windows") // NtSystemRoot
        memory.writeU32(kuserAddr + 0x260L, 19045)           // NtBuildNumber
        memory.writeU32(kuserAddr + 0x26CL, 10)              // NtMajorVersion
        memory.writeU32(kuserAddr + 0x270L, 0)               // NtMinorVersion
        memory.writeU32(kuserAddr + 0x320L, 1)               // TickCount.LowPart

        // Populate PEB_LDR_DATA (0x7FFE1000) & main LDR_DATA_TABLE_ENTRY (0x7FFE1100)
        val ldrEntry = ldrAddr + 0x100L
        val fullNameAddr = ldrAddr + 0x200L
        val baseNameAddr = ldrAddr + 0x400L
        val fullPath = "C:\\Users\\ExeCore\\${parsed.fileName}"
        memory.writeWString(fullNameAddr, fullPath)
        memory.writeWString(baseNameAddr, parsed.fileName)

        memory.writeU32(ldrAddr + 0x00L, 0x30)               // Length
        memory.writeU32(ldrAddr + 0x04L, 1)                  // Initialized
        memory.writeU32(ldrAddr + 0x0CL, ldrEntry.toInt())   // InLoadOrderModuleList.Flink
        memory.writeU32(ldrAddr + 0x10L, ldrEntry.toInt())   // InLoadOrderModuleList.Blink
        memory.writeU32(ldrAddr + 0x14L, (ldrEntry + 8L).toInt()) // InMemoryOrderModuleList.Flink
        memory.writeU32(ldrAddr + 0x18L, (ldrEntry + 8L).toInt()) // InMemoryOrderModuleList.Blink
        memory.writeU32(ldrAddr + 0x1CL, (ldrEntry + 16L).toInt()) // InInitializationOrderModuleList.Flink
        memory.writeU32(ldrAddr + 0x20L, (ldrEntry + 16L).toInt()) // InInitializationOrderModuleList.Blink

        memory.writeU32(ldrEntry + 0x00L, (ldrAddr + 0x0CL).toInt())
        memory.writeU32(ldrEntry + 0x04L, (ldrAddr + 0x0CL).toInt())
        memory.writeU32(ldrEntry + 0x08L, (ldrAddr + 0x14L).toInt())
        memory.writeU32(ldrEntry + 0x0CL, (ldrAddr + 0x14L).toInt())
        memory.writeU32(ldrEntry + 0x10L, (ldrAddr + 0x1CL).toInt())
        memory.writeU32(ldrEntry + 0x14L, (ldrAddr + 0x1CL).toInt())
        memory.writeU32(ldrEntry + 0x18L, imageBase.toInt()) // DllBase
        memory.writeU32(ldrEntry + 0x1CL, entryPointVa.toInt()) // EntryPoint
        memory.writeU32(ldrEntry + 0x20L, sizeOfImage.toInt()) // SizeOfImage
        memory.writeU16(ldrEntry + 0x24L, fullPath.length * 2)
        memory.writeU16(ldrEntry + 0x26L, (fullPath.length + 1) * 2)
        memory.writeU32(ldrEntry + 0x28L, fullNameAddr.toInt())
        memory.writeU16(ldrEntry + 0x2CL, parsed.fileName.length * 2)
        memory.writeU16(ldrEntry + 0x2EL, (parsed.fileName.length + 1) * 2)
        memory.writeU32(ldrEntry + 0x30L, baseNameAddr.toInt())

        // Populate RTL_USER_PROCESS_PARAMETERS (0x7FFE1600)
        val procParams = ldrAddr + 0x600L
        memory.writeU32(procParams + 0x00L, 0x200)
        memory.writeU32(procParams + 0x04L, 0x200)
        memory.writeU32(procParams + 0x08L, 1)               // Flags = NORMALIZED
        memory.writeU16(procParams + 0x38L, fullPath.length * 2)
        memory.writeU16(procParams + 0x3AL, (fullPath.length + 1) * 2)
        memory.writeU32(procParams + 0x3CL, fullNameAddr.toInt())
        memory.writeU16(procParams + 0x40L, fullPath.length * 2)
        memory.writeU16(procParams + 0x42L, (fullPath.length + 1) * 2)
        memory.writeU32(procParams + 0x44L, fullNameAddr.toInt())

        // Populate PEB fields
        memory.writeU32(pebAddr + 0x08L, imageBase.toInt())  // ImageBaseAddress
        memory.writeU32(pebAddr + 0x0CL, ldrAddr.toInt())    // Ldr
        memory.writeU32(pebAddr + 0x10L, procParams.toInt()) // ProcessParameters
        memory.writeU32(pebAddr + 0x18L, 0x20000000)         // ProcessHeap
        memory.writeU32(pebAddr + 0xA4L, 10)                 // OSMajorVersion
        memory.writeU32(pebAddr + 0xA8L, 0)                  // OSMinorVersion
        memory.writeU16(pebAddr + 0xACL, 19045)              // OSBuildNumber

        // Parse & initialize PE TLS Table (DataDirectory[9])
        val tlsCallbacks = mutableListOf<Long>()
        val tlsDir = parsed.optionalHeader.dataDirectories.getOrNull(9)
        if (tlsDir != null && tlsDir.virtualAddress != 0L && tlsDir.size >= 24L) {
            val tlsVa = imageBase + tlsDir.virtualAddress
            if (memory.isMapped(tlsVa + 20L)) {
                val startRaw = memory.readU32(tlsVa + 0L).toLong() and 0xFFFFFFFFL
                val endRaw = memory.readU32(tlsVa + 4L).toLong() and 0xFFFFFFFFL
                val indexVa = memory.readU32(tlsVa + 8L).toLong() and 0xFFFFFFFFL
                val callbacksVa = memory.readU32(tlsVa + 12L).toLong() and 0xFFFFFFFFL
                val zeroFill = memory.readU32(tlsVa + 16L).toLong() and 0xFFFFFFFFL

                if (indexVa != 0L && memory.isMapped(indexVa)) {
                    memory.writeU32(indexVa, 0)
                }
                val rawSize = if (endRaw > startRaw && (endRaw - startRaw) <= 0x10000L) (endRaw - startRaw).toInt() else 0
                val totalTlsSize = maxOf(0x1000L, rawSize + zeroFill.coerceIn(0L, 0x10000L))
                val tlsBlockAddr = memory.allocateDynamic(0x7FFE2000L, totalTlsSize, VirtualMemory.PROT_RW, "StaticTLS")
                if (rawSize > 0 && memory.isMapped(startRaw)) {
                    memory.writeBytes(tlsBlockAddr, memory.readBytes(startRaw, rawSize))
                }
                val tlsPtrArray = ldrAddr + 0x800L
                memory.writeU32(tlsPtrArray, tlsBlockAddr.toInt())
                memory.writeU32(tebAddr + 0x2CL, tlsPtrArray.toInt()) // ThreadLocalStoragePointer

                if (callbacksVa != 0L && memory.isMapped(callbacksVa)) {
                    var idx = 0
                    while (idx < 16 && memory.isMapped(callbacksVa + idx * 4L)) {
                        val cb = memory.readU32(callbacksVa + idx * 4L).toLong() and 0xFFFFFFFFL
                        if (cb == 0L) break
                        tlsCallbacks.add(cb)
                        idx++
                    }
                }
            }
        }

        return LoadedPeImage(
            parsed = parsed,
            actualImageBase = imageBase,
            entryPointVa = entryPointVa,
            stackBase = stackBase,
            stackTop = stackTop,
            pebAddress = pebAddr,
            tebAddress = tebAddr,
            iatStubToImport = stubToImport,
            addressLabels = addressLabels,
            tlsCallbacks = tlsCallbacks
        )
    }

    fun loadResourceModule(
        parsed: ParsedPeFile,
        memory: VirtualMemory,
        preferredBase: Long = 0x68000000L
    ): LoadedPeImage {
        val sizeOfImage = maxOf(0x2000L, parsed.optionalHeader.sizeOfImage)
        val actualBase = memory.allocateDynamic(
            preferredBase,
            sizeOfImage,
            VirtualMemory.PROT_READ,
            "RES:${parsed.fileName}"
        )
        val headerCopySize = minOf(
            parsed.rawBytes.size,
            maxOf(0x400, parsed.optionalHeader.sizeOfHeaders.toInt())
        )
        memory.writeBytes(actualBase, parsed.rawBytes, 0, headerCopySize)
        for (sec in parsed.sections) {
            val secVa = actualBase + sec.virtualAddress
            val rawOff = sec.pointerToRawData.toInt()
            val rawLen = sec.sizeOfRawData.toInt()
            if (rawOff >= 0 && rawLen > 0 && rawOff < parsed.rawBytes.size) {
                val safeLen = minOf(rawLen, parsed.rawBytes.size - rawOff)
                memory.writeBytes(secVa, parsed.rawBytes, rawOff, safeLen)
            }
        }
        return LoadedPeImage(
            parsed = parsed,
            actualImageBase = actualBase,
            entryPointVa = 0L,
            stackBase = 0L,
            stackTop = 0L,
            pebAddress = 0L,
            tebAddress = 0L,
            iatStubToImport = emptyMap(),
            addressLabels = mapOf(actualBase to "MUI:${parsed.fileName}"),
            tlsCallbacks = emptyList()
        )
    }

    /**
     * Loads a real executable PE32 DLL into virtual memory with base relocations (.reloc),
     * section permissions, relocated TLS callbacks, and export/entry-point metadata.
     * Import IAT binding and DllMain invocation are completed by Win32Kernel.
     */
    fun loadExecutableDll(
        parsed: ParsedPeFile,
        memory: VirtualMemory
    ): LoadedPeImage {
        if (parsed.is64Bit) {
            throw PeFormatException("64-bit DLL ${parsed.fileName} cannot execute on 32-bit IA-32 VM.")
        }
        val preferredBase = parsed.optionalHeader.imageBase.let {
            val masked = it and 0xFFFFFFFFL
            if (masked in 0x10000L..0x6F000000L) masked else 0x10000000L
        }
        val sizeOfImage = maxOf(0x2000L, parsed.optionalHeader.sizeOfImage)
        val actualBase = memory.allocateDynamic(
            preferredBase,
            sizeOfImage,
            VirtualMemory.PROT_RWX,
            "DLL:${parsed.fileName}"
        )

        val headerCopySize = minOf(
            parsed.rawBytes.size,
            maxOf(0x400, parsed.optionalHeader.sizeOfHeaders.toInt())
        )
        memory.writeBytes(actualBase, parsed.rawBytes, 0, headerCopySize)

        for (sec in parsed.sections) {
            val secVa = actualBase + sec.virtualAddress
            val memSize = maxOf(sec.virtualSize, sec.sizeOfRawData).coerceAtLeast(1L)
            var prot = VirtualMemory.PROT_READ
            if (sec.isWritable) prot = prot or VirtualMemory.PROT_WRITE
            if (sec.isExecutable) prot = prot or VirtualMemory.PROT_EXEC
            memory.mapRegion(secVa, memSize, prot or VirtualMemory.PROT_WRITE, "DLL:${parsed.fileName}:${sec.name}")

            val rawOff = sec.pointerToRawData.toInt()
            val rawLen = sec.sizeOfRawData.toInt()
            if (rawOff >= 0 && rawLen > 0 && rawOff < parsed.rawBytes.size) {
                val safeLen = minOf(rawLen, parsed.rawBytes.size - rawOff)
                memory.writeBytes(secVa, parsed.rawBytes, rawOff, safeLen)
            }
        }

        val delta = actualBase - (parsed.optionalHeader.imageBase and 0xFFFFFFFFL)
        if (delta != 0L) {
            applyBaseRelocations(parsed, memory, actualBase, delta)
        }

        val entryPointVa = if (parsed.optionalHeader.addressOfEntryPoint != 0L) {
            actualBase + parsed.optionalHeader.addressOfEntryPoint
        } else {
            0L
        }

        val addressLabels = LinkedHashMap<Long, String>()
        addressLabels[actualBase] = "DLL:${parsed.fileName}"
        if (entryPointVa != 0L) {
            addressLabels[entryPointVa] = "${parsed.fileName}!DllMain"
        }
        for (exp in parsed.exports) {
            if (exp.forwarderName == null && exp.rva != 0L) {
                addressLabels[actualBase + exp.rva] = "${parsed.fileName}!${exp.name}"
            }
        }

        val tlsCallbacks = mutableListOf<Long>()
        val tlsDir = parsed.optionalHeader.dataDirectories.getOrNull(9)
        if (tlsDir != null && tlsDir.virtualAddress != 0L && tlsDir.size >= 24L) {
            val tlsVa = actualBase + tlsDir.virtualAddress
            if (memory.isMapped(tlsVa + 20L)) {
                val indexVa = memory.readU32(tlsVa + 8L).toLong() and 0xFFFFFFFFL
                val callbacksVa = memory.readU32(tlsVa + 12L).toLong() and 0xFFFFFFFFL
                if (indexVa != 0L && memory.isMapped(indexVa)) {
                    memory.writeU32(indexVa, 0)
                }
                if (callbacksVa != 0L && memory.isMapped(callbacksVa)) {
                    var idx = 0
                    while (idx < 16 && memory.isMapped(callbacksVa + idx * 4L)) {
                        val cb = memory.readU32(callbacksVa + idx * 4L).toLong() and 0xFFFFFFFFL
                        if (cb == 0L) break
                        tlsCallbacks.add(cb)
                        idx++
                    }
                }
            }
        }

        return LoadedPeImage(
            parsed = parsed,
            actualImageBase = actualBase,
            entryPointVa = entryPointVa,
            stackBase = 0L,
            stackTop = 0L,
            pebAddress = 0L,
            tebAddress = 0L,
            iatStubToImport = emptyMap(),
            addressLabels = addressLabels,
            tlsCallbacks = tlsCallbacks
        )
    }

    private fun applyBaseRelocations(
        parsed: ParsedPeFile,
        memory: VirtualMemory,
        actualBase: Long,
        delta: Long
    ) {
        val relocDir = parsed.optionalHeader.dataDirectories.getOrNull(5) ?: return
        if (relocDir.virtualAddress == 0L || relocDir.size < 8L) return
        val relocStart = actualBase + relocDir.virtualAddress
        val relocEnd = relocStart + relocDir.size
        var cursor = relocStart
        var blocks = 0
        while (cursor + 8L <= relocEnd && blocks < 4096) {
            blocks++
            if (!memory.isMapped(cursor) || !memory.isMapped(cursor + 4L)) break
            val pageRva = memory.readU32(cursor).toLong() and 0xFFFFFFFFL
            val blockSize = memory.readU32(cursor + 4L).toLong() and 0xFFFFFFFFL
            if (blockSize < 8L || cursor + blockSize > relocEnd) break

            var entryOff = 8L
            while (entryOff + 2L <= blockSize) {
                val entry = memory.readU16(cursor + entryOff)
                val relocType = (entry ushr 12) and 0xF
                val offset = (entry and 0x0FFF).toLong()
                val targetVa = actualBase + pageRva + offset
                if (relocType != 0 && memory.isMapped(targetVa)) {
                    when (relocType) {
                        3 -> { // IMAGE_REL_BASED_HIGHLOW (x86 32-bit absolute address)
                            val cur = memory.readU32(targetVa).toLong() and 0xFFFFFFFFL
                            memory.writeU32(targetVa, ((cur + delta) and 0xFFFFFFFFL).toInt())
                        }
                        1 -> { // IMAGE_REL_BASED_HIGH
                            val cur = memory.readU16(targetVa)
                            memory.writeU16(targetVa, (cur + ((delta ushr 16).toInt() and 0xFFFF)) and 0xFFFF)
                        }
                        2 -> { // IMAGE_REL_BASED_LOW
                            val cur = memory.readU16(targetVa)
                            memory.writeU16(targetVa, (cur + (delta.toInt() and 0xFFFF)) and 0xFFFF)
                        }
                    }
                }
                entryOff += 2L
            }
            cursor += blockSize
        }
    }

    private fun parseImports(
        bytes: ByteArray,
        opt: OptionalHeader,
        sections: List<SectionHeader>
    ): List<ImportDllDescriptor> {
        val importDir = opt.dataDirectories.getOrNull(1) ?: return emptyList()
        if (importDir.virtualAddress == 0L || importDir.size == 0L) return emptyList()

        val result = mutableListOf<ImportDllDescriptor>()
        var descOffset = rvaToFileOffset(importDir.virtualAddress, sections) ?: return emptyList()

        var guard = 0
        while (descOffset + 20 <= bytes.size && guard < 256) {
            guard++
            val origFirstThunk = u32(bytes, descOffset)
            val timeDateStamp = u32(bytes, descOffset + 4)
            val forwarderChain = u32(bytes, descOffset + 8)
            val nameRva = u32(bytes, descOffset + 12)
            val firstThunk = u32(bytes, descOffset + 16)

            if (origFirstThunk == 0L && nameRva == 0L && firstThunk == 0L &&
                timeDateStamp == 0L && forwarderChain == 0L
            ) {
                break
            }

            val nameOff = rvaToFileOffset(nameRva, sections)
            val dllName = if (nameOff != null) readAsciiZ(bytes, nameOff) else "unknown.dll"

            val lookupRva = if (origFirstThunk != 0L) origFirstThunk else firstThunk
            val lookupOff = rvaToFileOffset(lookupRva, sections)
            val functions = mutableListOf<ImportedFunction>()

            if (lookupOff != null) {
                val entrySize = if (opt.isPe32Plus) 8 else 4
                var idx = 0
                while (idx < 2048) {
                    val thunkOff = lookupOff + idx * entrySize
                    if (thunkOff + entrySize > bytes.size) break
                    val thunkVal = if (opt.isPe32Plus) u64(bytes, thunkOff) else u32(bytes, thunkOff)
                    if (thunkVal == 0L) break

                    val isOrdinal = if (opt.isPe32Plus) {
                        (thunkVal ushr 63) != 0L
                    } else {
                        (thunkVal and 0x80000000L) != 0L
                    }
                    val iatRva = firstThunk + idx * entrySize
                    val iatVa = opt.imageBase + iatRva

                    if (isOrdinal) {
                        val ord = (thunkVal and 0xFFFFL).toInt()
                        functions.add(
                            ImportedFunction(
                                dllName = dllName,
                                functionName = null,
                                ordinal = ord,
                                hint = 0,
                                iatRva = iatRva,
                                iatVa = iatVa
                            )
                        )
                    } else {
                        val hintNameRva = thunkVal and 0x7FFFFFFFL
                        val hintNameOff = rvaToFileOffset(hintNameRva, sections)
                        if (hintNameOff != null && hintNameOff + 2 < bytes.size) {
                            val hint = u16(bytes, hintNameOff)
                            val fnName = readAsciiZ(bytes, hintNameOff + 2)
                            functions.add(
                                ImportedFunction(
                                    dllName = dllName,
                                    functionName = fnName,
                                    ordinal = null,
                                    hint = hint,
                                    iatRva = iatRva,
                                    iatVa = iatVa
                                )
                            )
                        }
                    }
                    idx++
                }
            }

            result.add(
                ImportDllDescriptor(
                    dllName = dllName,
                    originalFirstThunk = origFirstThunk,
                    firstThunk = firstThunk,
                    functions = functions
                )
            )
            descOffset += 20
        }

        return result
    }

    private fun parseExports(
        bytes: ByteArray,
        opt: OptionalHeader,
        sections: List<SectionHeader>
    ): List<ExportEntry> {
        val exportDir = opt.dataDirectories.getOrNull(0) ?: return emptyList()
        if (exportDir.virtualAddress == 0L || exportDir.size == 0L) return emptyList()
        val off = rvaToFileOffset(exportDir.virtualAddress, sections) ?: return emptyList()
        if (off + 40 > bytes.size) return emptyList()

        val baseOrd = u32(bytes, off + 16).toInt()
        val numFunctions = u32(bytes, off + 20).toInt().coerceIn(0, 4096)
        val numNames = u32(bytes, off + 24).toInt().coerceIn(0, 4096)
        val addrOfFuncsOff = rvaToFileOffset(u32(bytes, off + 28), sections) ?: return emptyList()
        val addrOfNamesOff = rvaToFileOffset(u32(bytes, off + 32), sections) ?: return emptyList()
        val addrOfOrdsOff = rvaToFileOffset(u32(bytes, off + 36), sections) ?: return emptyList()

        val expStart = exportDir.virtualAddress
        val expEnd = expStart + exportDir.size
        val exports = mutableListOf<ExportEntry>()
        val coveredOrdIndices = HashSet<Int>()
        for (i in 0 until numNames) {
            if (addrOfNamesOff + i * 4 + 4 > bytes.size) break
            if (addrOfOrdsOff + i * 2 + 2 > bytes.size) break
            val nameRva = u32(bytes, addrOfNamesOff + i * 4)
            val ordIdx = u16(bytes, addrOfOrdsOff + i * 2)
            if (ordIdx >= numFunctions || addrOfFuncsOff + ordIdx * 4 + 4 > bytes.size) continue
            coveredOrdIndices.add(ordIdx)
            val funcRva = u32(bytes, addrOfFuncsOff + ordIdx * 4)
            val nameOff = rvaToFileOffset(nameRva, sections)
            val name = if (nameOff != null) readAsciiZ(bytes, nameOff) else "Ordinal_${baseOrd + ordIdx}"
            val forwarder = if (funcRva in expStart until expEnd) {
                rvaToFileOffset(funcRva, sections)?.let { readAsciiZ(bytes, it) }
            } else {
                null
            }
            exports.add(ExportEntry(name = name, ordinal = baseOrd + ordIdx, rva = funcRva, forwarderName = forwarder))
        }
        for (ordIdx in 0 until numFunctions) {
            if (ordIdx in coveredOrdIndices || addrOfFuncsOff + ordIdx * 4 + 4 > bytes.size) continue
            val funcRva = u32(bytes, addrOfFuncsOff + ordIdx * 4)
            if (funcRva == 0L) continue
            val forwarder = if (funcRva in expStart until expEnd) {
                rvaToFileOffset(funcRva, sections)?.let { readAsciiZ(bytes, it) }
            } else {
                null
            }
            exports.add(
                ExportEntry(
                    name = "Ordinal_${baseOrd + ordIdx}",
                    ordinal = baseOrd + ordIdx,
                    rva = funcRva,
                    forwarderName = forwarder
                )
            )
        }
        return exports
    }

    fun rvaToFileOffset(rva: Long, sections: List<SectionHeader>): Int? {
        for (sec in sections) {
            val secEnd = sec.virtualAddress + maxOf(sec.virtualSize, sec.sizeOfRawData)
            if (rva >= sec.virtualAddress && rva < secEnd) {
                val delta = rva - sec.virtualAddress
                if (delta < sec.sizeOfRawData) {
                    return (sec.pointerToRawData + delta).toInt()
                }
            }
        }
        return if (rva < 0x1000L) rva.toInt() else null
    }

    private fun u8(b: ByteArray, off: Int): Int = b[off].toInt() and 0xFF
    private fun u16(b: ByteArray, off: Int): Int =
        (b[off].toInt() and 0xFF) or ((b[off + 1].toInt() and 0xFF) shl 8)

    private fun u32(b: ByteArray, off: Int): Long =
        (b[off].toLong() and 0xFFL) or
            ((b[off + 1].toLong() and 0xFFL) shl 8) or
            ((b[off + 2].toLong() and 0xFFL) shl 16) or
            ((b[off + 3].toLong() and 0xFFL) shl 24)

    private fun u64(b: ByteArray, off: Int): Long =
        u32(b, off) or (u32(b, off + 4) shl 32)

    private fun readAsciiZ(b: ByteArray, offset: Int): String {
        var i = offset
        val sb = StringBuilder()
        while (i < b.size && i - offset < 256) {
            val c = b[i].toInt() and 0xFF
            if (c == 0) break
            sb.append(c.toChar())
            i++
        }
        return sb.toString()
    }
}
