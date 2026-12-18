package com.example.core.parser

import java.io.ByteArrayInputStream
import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder

data class ElfMetadata(
    val isValidElf: Boolean,
    val is64Bit: Boolean = true,
    val abi: String = "unknown",
    val soName: String = "",
    val dtNeeded: List<String> = emptyList(),
    val rPaths: List<String> = emptyList(),
    val error: String? = null
)

/**
 * Parseur ELF32 / ELF64 autonome en Kotlin pur.
 * Permet d'extraire DT_NEEDED, DT_SONAME, DT_RPATH et DT_RUNPATH même sans readelf/objdump.
 */
object ElfParser {

    private const val ELFMAG0 = 0x7F.toByte()
    private const val ELFMAG1 = 'E'.code.toByte()
    private const val ELFMAG2 = 'L'.code.toByte()
    private const val ELFMAG3 = 'F'.code.toByte()

    private const val ELFCLASS32 = 1
    private const val ELFCLASS64 = 2
    private const val ELFDATA2LSB = 1

    private const val EM_ARM = 40
    private const val EM_386 = 3
    private const val EM_X86_64 = 62
    private const val EM_AARCH64 = 183

    private const val PT_LOAD = 1
    private const val PT_DYNAMIC = 2

    private const val DT_NULL = 0L
    private const val DT_NEEDED = 1L
    private const val DT_STRTAB = 5L
    private const val DT_STRSZ = 10L
    private const val DT_SONAME = 14L
    private const val DT_RPATH = 15L
    private const val DT_RUNPATH = 29L

    fun parse(file: File): ElfMetadata {
        return try {
            RandomAccessFile(file, "r").use { raf ->
                val len = raf.length()
                if (len < 64L || len > 128L * 1024L * 1024L) {
                    return ElfMetadata(isValidElf = false, error = "Taille ELF hors plage: $len")
                }
                val bytes = ByteArray(len.toInt())
                raf.readFully(bytes)
                parse(bytes)
            }
        } catch (e: Exception) {
            ElfMetadata(isValidElf = false, error = e.message)
        }
    }

    fun parse(bytes: ByteArray): ElfMetadata {
        if (bytes.size < 52) return ElfMetadata(isValidElf = false, error = "Fichier trop court")
        if (bytes[0] != ELFMAG0 || bytes[1] != ELFMAG1 || bytes[2] != ELFMAG2 || bytes[3] != ELFMAG3) {
            return ElfMetadata(isValidElf = false, error = "Signature ELF absente")
        }

        val elfClass = bytes[4].toInt() and 0xFF
        val dataEnc = bytes[5].toInt() and 0xFF
        val is64 = when (elfClass) {
            ELFCLASS64 -> true
            ELFCLASS32 -> false
            else -> return ElfMetadata(isValidElf = false, error = "Classe ELF inconnue: $elfClass")
        }

        val order = if (dataEnc == ELFDATA2LSB) ByteOrder.LITTLE_ENDIAN else ByteOrder.BIG_ENDIAN
        val buf = ByteBuffer.wrap(bytes).order(order)

        val eMachine = buf.getShort(18).toInt() and 0xFFFF
        val abi = when (eMachine) {
            EM_AARCH64 -> "arm64-v8a"
            EM_ARM -> "armeabi-v7a"
            EM_X86_64 -> "x86_64"
            EM_386 -> "x86"
            else -> "machine_$eMachine"
        }

        val phOff: Long
        val phEntSize: Int
        val phNum: Int

        if (is64) {
            if (bytes.size < 64) return ElfMetadata(isValidElf = false, error = "En-tête ELF64 incomplet")
            phOff = buf.getLong(32)
            phEntSize = buf.getShort(54).toInt() and 0xFFFF
            phNum = buf.getShort(56).toInt() and 0xFFFF
        } else {
            phOff = buf.getInt(28).toLong() and 0xFFFFFFFFL
            phEntSize = buf.getShort(42).toInt() and 0xFFFF
            phNum = buf.getShort(44).toInt() and 0xFFFF
        }

        data class LoadSegment(val vAddr: Long, val offset: Long, val fileSize: Long)

        val loadSegments = mutableListOf<LoadSegment>()
        var dynOff = -1L
        var dynSize = 0L

        for (i in 0 until phNum) {
            val base = phOff + i.toLong() * phEntSize
            if (base < 0 || base + phEntSize > bytes.size) break
            val pType = buf.getInt(base.toInt())
            val pOffset: Long
            val pVAddr: Long
            val pFileSz: Long
            if (is64) {
                if (phEntSize < 56) break
                pOffset = buf.getLong((base + 8).toInt())
                pVAddr = buf.getLong((base + 16).toInt())
                pFileSz = buf.getLong((base + 32).toInt())
            } else {
                if (phEntSize < 32) break
                pOffset = buf.getInt((base + 4).toInt()).toLong() and 0xFFFFFFFFL
                pVAddr = buf.getInt((base + 8).toInt()).toLong() and 0xFFFFFFFFL
                pFileSz = buf.getInt((base + 16).toInt()).toLong() and 0xFFFFFFFFL
            }
            if (pType == PT_LOAD) {
                loadSegments.add(LoadSegment(pVAddr, pOffset, pFileSz))
            } else if (pType == PT_DYNAMIC) {
                dynOff = pOffset
                dynSize = pFileSz
            }
        }

        if (dynOff < 0 || dynOff >= bytes.size || dynSize <= 0) {
            return ElfMetadata(isValidElf = true, is64Bit = is64, abi = abi)
        }

        fun vaddrToOffset(vAddr: Long): Long? {
            for (seg in loadSegments) {
                if (vAddr >= seg.vAddr && vAddr < seg.vAddr + seg.fileSize) {
                    return seg.offset + (vAddr - seg.vAddr)
                }
            }
            return if (vAddr in 0 until bytes.size.toLong()) vAddr else null
        }

        val entrySize = if (is64) 16 else 8
        val endDyn = minOf(dynOff + dynSize, bytes.size.toLong())
        var strTabVAddr = -1L
        var strTabSize = 0L
        val neededOffsets = mutableListOf<Long>()
        var soNameOffset = -1L
        val rPathOffsets = mutableListOf<Long>()

        var cursor = dynOff
        while (cursor + entrySize <= endDyn) {
            val tag: Long
            val value: Long
            if (is64) {
                tag = buf.getLong(cursor.toInt())
                value = buf.getLong((cursor + 8).toInt())
            } else {
                tag = buf.getInt(cursor.toInt()).toLong()
                value = buf.getInt((cursor + 4).toInt()).toLong() and 0xFFFFFFFFL
            }
            when (tag) {
                DT_NULL -> break
                DT_NEEDED -> neededOffsets.add(value)
                DT_STRTAB -> strTabVAddr = value
                DT_STRSZ -> strTabSize = value
                DT_SONAME -> soNameOffset = value
                DT_RPATH, DT_RUNPATH -> rPathOffsets.add(value)
            }
            cursor += entrySize
        }

        val strTabOff = if (strTabVAddr >= 0) vaddrToOffset(strTabVAddr) else null
        if (strTabOff == null || strTabOff < 0 || strTabOff >= bytes.size) {
            return ElfMetadata(isValidElf = true, is64Bit = is64, abi = abi)
        }

        val maxStrEnd = if (strTabSize > 0) {
            minOf(strTabOff + strTabSize, bytes.size.toLong()).toInt()
        } else {
            bytes.size
        }

        fun readCString(relOffset: Long): String {
            if (relOffset < 0) return ""
            val start = strTabOff + relOffset
            if (start < 0 || start >= maxStrEnd) return ""
            var end = start.toInt()
            while (end < maxStrEnd && bytes[end] != 0.toByte()) {
                end++
            }
            return String(bytes, start.toInt(), end - start.toInt(), Charsets.UTF_8)
        }

        val soName = if (soNameOffset >= 0) readCString(soNameOffset) else ""
        val needed = neededOffsets.mapNotNull { off -> readCString(off).takeIf { it.isNotBlank() } }.distinct()
        val rPaths = rPathOffsets.flatMap { off ->
            readCString(off).split(':').filter { it.isNotBlank() }
        }.distinct()

        return ElfMetadata(
            isValidElf = true,
            is64Bit = is64,
            abi = abi,
            soName = soName,
            dtNeeded = needed,
            rPaths = rPaths
        )
    }

    /**
     * Fallback depuis la sortie de `readelf -d` si disponible et que le fichier est trop volumineux.
     */
    fun parseReadelfDynamicOutput(output: String): List<String> {
        val neededRegex = Regex("\\(NEEDED\\)\\s+Shared library:\\s+\\[([^\\]]+)]")
        return neededRegex.findAll(output).map { it.groupValues[1].trim() }.distinct().toList()
    }
}
