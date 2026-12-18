package com.example.core.parser

import java.nio.ByteBuffer
import java.nio.ByteOrder

data class ParsedManifest(
    val packageName: String = "",
    val versionName: String = "",
    val versionCode: Long = 0L,
    val sharedUserId: String = "",
    val usesLibraries: List<String> = emptyList(),
    val usesNativeLibraries: List<String> = emptyList(),
    val permissions: List<String> = emptyList(),
    val metaDataKeys: List<String> = emptyList()
)

/**
 * Décodeur autonome d'AndroidManifest.xml binaire (format AXML / ResXML_chunk).
 * Fonctionne sans aapt2 ni apktool.
 */
object AxmlManifestParser {

    private const val CHUNK_AXML_FILE = 0x0003
    private const val CHUNK_STRING_POOL = 0x0001
    private const val CHUNK_RESOURCE_IDS = 0x0180
    private const val CHUNK_START_ELEMENT = 0x0102
    private const val FLAG_UTF8 = 0x00000100

    private const val TYPE_STRING = 0x03
    private const val TYPE_INT_DEC = 0x10
    private const val TYPE_INT_HEX = 0x11

    fun parse(bytes: ByteArray): ParsedManifest {
        if (bytes.size < 8) return ParsedManifest()
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val fileType = buf.getShort(0).toInt() and 0xFFFF
        if (fileType != CHUNK_AXML_FILE) {
            return parsePlainTextFallback(String(bytes, Charsets.UTF_8))
        }

        val strings = mutableListOf<String>()
        var offset = 8

        var packageName = ""
        var versionName = ""
        var versionCode = 0L
        var sharedUserId = ""
        val usesLibs = linkedSetOf<String>()
        val usesNativeLibs = linkedSetOf<String>()
        val permissions = linkedSetOf<String>()
        val metaKeys = linkedSetOf<String>()

        while (offset + 8 <= bytes.size) {
            val chunkType = buf.getShort(offset).toInt() and 0xFFFF
            val headerSize = buf.getShort(offset + 2).toInt() and 0xFFFF
            val chunkSize = buf.getInt(offset + 4)
            if (chunkSize < 8 || offset + chunkSize > bytes.size) break

            when (chunkType) {
                CHUNK_STRING_POOL -> {
                    strings.clear()
                    strings.addAll(parseStringPool(buf, bytes, offset, chunkSize))
                }
                CHUNK_RESOURCE_IDS -> {
                    // Ignoré : les noms d'attributs proviennent du StringPool
                }
                CHUNK_START_ELEMENT -> {
                    if (offset + 36 <= bytes.size) {
                        val nameIdx = buf.getInt(offset + 20)
                        val attrStart = buf.getShort(offset + 24).toInt() and 0xFFFF
                        val attrSize = buf.getShort(offset + 26).toInt() and 0xFFFF
                        val attrCount = buf.getShort(offset + 28).toInt() and 0xFFFF
                        val tagName = strings.getOrNull(nameIdx).orEmpty()

                        var attrNameValue = ""
                        val attrsBase = offset + 16 + attrStart
                        for (i in 0 until attrCount) {
                            val aOff = attrsBase + i * attrSize
                            if (aOff + 20 > bytes.size || attrSize < 20) break
                            val aNameIdx = buf.getInt(aOff + 4)
                            val rawValIdx = buf.getInt(aOff + 8)
                            val valType = (buf.get(aOff + 15).toInt() and 0xFF)
                            val valData = buf.getInt(aOff + 16)
                            val attrName = strings.getOrNull(aNameIdx).orEmpty()

                            val stringVal = when {
                                rawValIdx >= 0 -> strings.getOrNull(rawValIdx).orEmpty()
                                valType == TYPE_STRING && valData >= 0 -> strings.getOrNull(valData).orEmpty()
                                else -> ""
                            }

                            when (tagName) {
                                "manifest" -> when (attrName) {
                                    "package" -> packageName = stringVal
                                    "versionName" -> versionName = stringVal
                                    "sharedUserId" -> sharedUserId = stringVal
                                    "versionCode" -> if (valType == TYPE_INT_DEC || valType == TYPE_INT_HEX) {
                                        versionCode = valData.toLong() and 0xFFFFFFFFL
                                    }
                                }
                                "uses-library", "uses-native-library", "uses-permission",
                                "uses-permission-sdk-23", "meta-data" -> {
                                    if (attrName == "name") attrNameValue = stringVal
                                }
                            }
                        }

                        when (tagName) {
                            "uses-library" -> if (attrNameValue.isNotBlank()) usesLibs.add(attrNameValue)
                            "uses-native-library" -> if (attrNameValue.isNotBlank()) usesNativeLibs.add(attrNameValue)
                            "uses-permission", "uses-permission-sdk-23" -> {
                                if (attrNameValue.isNotBlank()) permissions.add(attrNameValue)
                            }
                            "meta-data" -> if (attrNameValue.isNotBlank()) metaKeys.add(attrNameValue)
                        }
                    }
                }
            }

            offset += chunkSize
        }

        return ParsedManifest(
            packageName = packageName,
            versionName = versionName,
            versionCode = versionCode,
            sharedUserId = sharedUserId,
            usesLibraries = usesLibs.toList(),
            usesNativeLibraries = usesNativeLibs.toList(),
            permissions = permissions.toList(),
            metaDataKeys = metaKeys.toList()
        )
    }

    private fun parseStringPool(buf: ByteBuffer, bytes: ByteArray, offset: Int, chunkSize: Int): List<String> {
        if (offset + 28 > bytes.size) return emptyList()
        val stringCount = buf.getInt(offset + 8)
        val flags = buf.getInt(offset + 16)
        val stringsStart = buf.getInt(offset + 20)
        val isUtf8 = (flags and FLAG_UTF8) != 0

        val offsetsBase = offset + 28
        val dataBase = offset + stringsStart
        val chunkEnd = offset + chunkSize
        val result = ArrayList<String>(stringCount.coerceAtLeast(0))

        for (i in 0 until stringCount) {
            val offPos = offsetsBase + i * 4
            if (offPos + 4 > chunkEnd) break
            val strRel = buf.getInt(offPos)
            val strPos = dataBase + strRel
            if (strPos < dataBase || strPos >= chunkEnd) {
                result.add("")
                continue
            }

            if (isUtf8) {
                var p = strPos
                // Longueur en caractères UTF-16 (encodage 1 ou 2 octets)
                val u16LenFirst = bytes[p].toInt() and 0xFF
                p += if ((u16LenFirst and 0x80) != 0) 2 else 1
                if (p >= chunkEnd) {
                    result.add("")
                    continue
                }
                // Longueur en octets UTF-8
                val u8First = bytes[p].toInt() and 0xFF
                val byteLen = if ((u8First and 0x80) != 0) {
                    if (p + 1 >= chunkEnd) 0 else ((u8First and 0x7F) shl 8) or (bytes[p + 1].toInt() and 0xFF)
                } else {
                    u8First
                }
                p += if ((u8First and 0x80) != 0) 2 else 1
                val safeLen = byteLen.coerceAtMost(chunkEnd - p).coerceAtLeast(0)
                result.add(String(bytes, p, safeLen, Charsets.UTF_8))
            } else {
                if (strPos + 2 > chunkEnd) {
                    result.add("")
                    continue
                }
                val firstShort = buf.getShort(strPos).toInt() and 0xFFFF
                val charCount: Int
                val startBytes: Int
                if ((firstShort and 0x8000) != 0) {
                    if (strPos + 4 > chunkEnd) {
                        result.add("")
                        continue
                    }
                    val secondShort = buf.getShort(strPos + 2).toInt() and 0xFFFF
                    charCount = ((firstShort and 0x7FFF) shl 16) or secondShort
                    startBytes = strPos + 4
                } else {
                    charCount = firstShort
                    startBytes = strPos + 2
                }
                val byteLen = (charCount * 2).coerceAtMost(chunkEnd - startBytes).coerceAtLeast(0)
                result.add(String(bytes, startBytes, byteLen, Charsets.UTF_16LE))
            }
        }
        return result
    }

    private fun parsePlainTextFallback(xml: String): ParsedManifest {
        val pkg = Regex("package=\"([^\"]+)\"").find(xml)?.groupValues?.get(1).orEmpty()
        val vName = Regex("android:versionName=\"([^\"]+)\"").find(xml)?.groupValues?.get(1).orEmpty()
        val vCode = Regex("android:versionCode=\"([0-9]+)\"").find(xml)?.groupValues?.get(1)?.toLongOrNull() ?: 0L
        val shared = Regex("android:sharedUserId=\"([^\"]+)\"").find(xml)?.groupValues?.get(1).orEmpty()
        val usesLibs = Regex("<uses-library[^>]*android:name=\"([^\"]+)\"").findAll(xml).map { it.groupValues[1] }.distinct().toList()
        val usesNative = Regex("<uses-native-library[^>]*android:name=\"([^\"]+)\"").findAll(xml).map { it.groupValues[1] }.distinct().toList()
        val perms = Regex("<uses-permission[^>]*android:name=\"([^\"]+)\"").findAll(xml).map { it.groupValues[1] }.distinct().toList()
        return ParsedManifest(pkg, vName, vCode, shared, usesLibs, usesNative, perms)
    }
}
