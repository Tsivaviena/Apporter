package com.example.core.parser

data class VintfHalEntry(
    val name: String,
    val format: String,
    val transport: String,
    val versions: List<String>,
    val interfaces: List<String>,
    val sourceFile: String
) {
    val signatureKey: String
        get() = "$name|$format|${versions.sorted().joinToString(",")}"
}

/**
 * Analyse les manifests VINTF XML (hidl / aidl) et compare les HALs entre deux partitions vendor.
 */
object VintfParser {

    private val HAL_BLOCK_REGEX = Regex("<hal\\s*([^>]*)>(.*?)</hal>", setOf(RegexOption.DOT_MATCHES_ALL, RegexOption.IGNORE_CASE))
    private val FORMAT_ATTR_REGEX = Regex("format\\s*=\\s*\"([^\"]+)\"", RegexOption.IGNORE_CASE)
    private val NAME_TAG_REGEX = Regex("<name>\\s*([^<]+?)\\s*</name>", RegexOption.IGNORE_CASE)
    private val TRANSPORT_TAG_REGEX = Regex("<transport[^>]*>\\s*([^<]+?)\\s*</transport>", RegexOption.IGNORE_CASE)
    private val VERSION_TAG_REGEX = Regex("<version>\\s*([^<]+?)\\s*</version>", RegexOption.IGNORE_CASE)
    private val INTERFACE_NAME_REGEX = Regex("<interface>\\s*<name>\\s*([^<]+?)\\s*</name>", setOf(RegexOption.DOT_MATCHES_ALL, RegexOption.IGNORE_CASE))

    fun parseManifestXml(xml: String, sourceFile: String): List<VintfHalEntry> {
        val entries = mutableListOf<VintfHalEntry>()
        HAL_BLOCK_REGEX.findAll(xml).forEach { match ->
            val attrs = match.groupValues[1]
            val body = match.groupValues[2]
            val name = NAME_TAG_REGEX.find(body)?.groupValues?.get(1)?.trim().orEmpty()
            if (name.isEmpty()) return@forEach
            val format = FORMAT_ATTR_REGEX.find(attrs)?.groupValues?.get(1)?.trim()?.lowercase() ?: "hidl"
            val transport = TRANSPORT_TAG_REGEX.find(body)?.groupValues?.get(1)?.trim().orEmpty()
            val versions = VERSION_TAG_REGEX.findAll(body).map { it.groupValues[1].trim() }.distinct().toList()
            val interfaces = INTERFACE_NAME_REGEX.findAll(body).map { it.groupValues[1].trim() }.distinct().toList()
            entries.add(
                VintfHalEntry(
                    name = name,
                    format = format,
                    transport = transport,
                    versions = versions,
                    interfaces = interfaces,
                    sourceFile = sourceFile
                )
            )
        }
        return entries
    }

    fun isCameraOrVendorRelated(halName: String, extraHints: Set<String> = emptySet()): Boolean {
        val lower = halName.lowercase()
        if (extraHints.any { hint -> lower.contains(hint.lowercase().substringBefore('@')) }) {
            return true
        }
        return lower.contains("camera") ||
            lower.contains("xiaomi") ||
            lower.contains("miui") ||
            lower.contains("mialgo") ||
            lower.contains("bgservice") ||
            lower.contains("campostproc") ||
            lower.contains("quickcamera") ||
            lower.contains("displayfeature") ||
            lower.contains("misight") ||
            lower.contains("mtdservice") ||
            lower.contains("mfidoca") ||
            lower.contains("soter") ||
            lower.contains("qti.hardware.perf") ||
            lower.contains("vendor.qti.hardware.camera") ||
            lower.contains("vendor.mediatek.hardware.camera")
    }
}
