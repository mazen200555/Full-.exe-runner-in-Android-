package com.example.core.pe

/**
 * Complete Portable Executable (PE32 / PE32+) data structures.
 */
data class DosHeader(
    val eMagic: Int,
    val eLfanew: Int
)

data class CoffHeader(
    val machine: Int,
    val numberOfSections: Int,
    val timeDateStamp: Long,
    val pointerToSymbolTable: Long,
    val numberOfSymbols: Long,
    val sizeOfOptionalHeader: Int,
    val characteristics: Int
) {
    val machineName: String
        get() = when (machine) {
            0x014C -> "x86 (IA-32)"
            0x8664 -> "x64 (AMD64)"
            0x01C0 -> "ARM"
            0xAA64 -> "ARM64"
            else -> "0x${machine.toString(16).uppercase()}"
        }
}

data class DataDirectory(
    val name: String,
    val virtualAddress: Long,
    val size: Long
)

data class OptionalHeader(
    val magic: Int,
    val isPe32Plus: Boolean,
    val majorLinkerVersion: Int,
    val minorLinkerVersion: Int,
    val sizeOfCode: Long,
    val sizeOfInitializedData: Long,
    val sizeOfUninitializedData: Long,
    val addressOfEntryPoint: Long,
    val baseOfCode: Long,
    val imageBase: Long,
    val sectionAlignment: Long,
    val fileAlignment: Long,
    val majorOsVersion: Int,
    val minorOsVersion: Int,
    val sizeOfImage: Long,
    val sizeOfHeaders: Long,
    val checkSum: Long,
    val subsystem: Int,
    val dllCharacteristics: Int,
    val sizeOfStackReserve: Long,
    val sizeOfStackCommit: Long,
    val sizeOfHeapReserve: Long,
    val sizeOfHeapCommit: Long,
    val numberOfRvaAndSizes: Long,
    val dataDirectories: List<DataDirectory>
) {
    val subsystemName: String
        get() = when (subsystem) {
            1 -> "Native"
            2 -> "Windows GUI"
            3 -> "Windows Console (CUI)"
            else -> "Subsystem($subsystem)"
        }
}

data class SectionHeader(
    val name: String,
    val virtualSize: Long,
    val virtualAddress: Long,
    val sizeOfRawData: Long,
    val pointerToRawData: Long,
    val characteristics: Long
) {
    val isReadable: Boolean get() = (characteristics and 0x40000000L) != 0L
    val isWritable: Boolean get() = (characteristics and 0x80000000L) != 0L
    val isExecutable: Boolean get() = (characteristics and 0x20000000L) != 0L
    val permissionString: String
        get() = buildString {
            append(if (isReadable) 'R' else '-')
            append(if (isWritable) 'W' else '-')
            append(if (isExecutable) 'X' else '-')
        }
}

data class ImportedFunction(
    val dllName: String,
    val functionName: String?,
    val ordinal: Int?,
    val hint: Int,
    val iatRva: Long,
    val iatVa: Long,
    var boundStubAddress: Long = 0L
) {
    val displayName: String
        get() = functionName ?: "#${ordinal ?: 0}"
}

data class ImportDllDescriptor(
    val dllName: String,
    val originalFirstThunk: Long,
    val firstThunk: Long,
    val functions: List<ImportedFunction>
)

data class ExportEntry(
    val name: String,
    val ordinal: Int,
    val rva: Long,
    val forwarderName: String? = null
)

data class ParsedPeFile(
    val fileName: String,
    val rawBytes: ByteArray,
    val dosHeader: DosHeader,
    val coffHeader: CoffHeader,
    val optionalHeader: OptionalHeader,
    val sections: List<SectionHeader>,
    val imports: List<ImportDllDescriptor>,
    val exports: List<ExportEntry>
) {
    val is64Bit: Boolean get() = optionalHeader.isPe32Plus
    val entryPointVa: Long get() = optionalHeader.imageBase + optionalHeader.addressOfEntryPoint
}

data class LoadedPeImage(
    val parsed: ParsedPeFile,
    val actualImageBase: Long,
    val entryPointVa: Long,
    val stackBase: Long,
    val stackTop: Long,
    val pebAddress: Long,
    val tebAddress: Long,
    val iatStubToImport: Map<Long, ImportedFunction>,
    val addressLabels: Map<Long, String>,
    val tlsCallbacks: List<Long> = emptyList()
)
