package com.example.core.parser

import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.util.zip.ZipInputStream

data class ApkInspectionResult(
    val manifest: ParsedManifest,
    val embeddedLibs: List<String>,
    val dexLibHints: List<String>,
    val halHints: List<String>,
    val propHints: List<String>,
    val configPathHints: List<String>,
    val featureHints: List<String> = emptyList()
)

/**
 * Inspecte une archive APK en profondeur pour extraire :
 * - AndroidManifest.xml (via AxmlManifestParser)
 * - Bibliothèques natives embarquées (lib/ABI/...)
 * - Références DEX, assets/ et res/raw/ vers :
 *   - .so explicites et appels loadLibrary/dlopen sans extension
 *   - HALs caméra HIDL/AIDL & interfaces Xiaomi/QTI/MTK
 *   - Propriétés système/vendor (aux lenses, privapp, mialgo, miui)
 *   - Chemins /vendor/, /odm/, /product/, /system_ext/, /system/
 */
object ApkInspector {

    private val SO_REGEX = Regex("\\b(lib[a-zA-Z0-9_+.-]{2,72}\\.so)\\b")
    private val LOAD_LIB_REGEX = Regex("loadLibrary\\s*\\(\\s*\"([a-zA-Z0-9_+.-]{2,64})\"\\s*\\)|dlopen\\s*\\(\\s*\"([^\"]{2,96}\\.so)\"")
    private val RAW_CAM_LIB_REGEX = Regex("\\b(mialgo[a-zA-Z0-9_.-]{1,48}|mibokeh[a-zA-Z0-9_.-]{0,40}|arcsoft_[a-zA-Z0-9_.-]{1,48}|leica_[a-zA-Z0-9_.-]{1,40}|supernight[a-zA-Z0-9_.-]{0,40}|dualcam[a-zA-Z0-9_.-]{0,40})\\b")
    private val HAL_REGEX = Regex("\\b((?:android\\.hardware\\.camera|vendor\\.xiaomi\\.hardware\\.[a-z0-9_]+|vendor\\.qti\\.hardware\\.camera|vendor\\.mediatek\\.hardware\\.camera|com\\.xiaomi\\.camera\\.[a-z0-9_]+)[a-zA-Z0-9_@.-]*)\\b")
    private val PROP_REGEX = Regex("\\b((?:persist\\.vendor\\.camera|persist\\.camera|persist\\.sys\\.camera|vendor\\.camera|ro\\.vendor\\.camera|ro\\.camera|ro\\.product\\.mod_device|ro\\.product\\.marketname|ro\\.miui\\.|ro\\.boot\\.hwc|persist\\.vendor\\.aux)[a-zA-Z0-9_.-]{0,64})\\b")
    private val CONFIG_PATH_REGEX = Regex("(/(?:vendor|system|system_ext|product|odm)/(?:etc|lib64|lib|framework|overlay|bin)/[a-zA-Z0-9_./-]{3,110})")
    private val FEATURE_HINT_REGEX = Regex("\\b((?:support_camera|is_camera|camera_supported|support_leica|support_ultra_wide|support_tele|support_macro|support_8k|support_portrait|support_night|support_watermark)[a-zA-Z0-9_]{0,64})\\b")

    private const val MAX_LIBS = 400
    private const val MAX_HALS = 150
    private const val MAX_PROPS = 200
    private const val MAX_CONFIGS = 200
    private const val MAX_FEATURES = 160

    fun inspect(apkFile: File): ApkInspectionResult {
        var manifest = ParsedManifest()
        val embeddedLibs = linkedSetOf<String>()
        val dexLibHints = linkedSetOf<String>()
        val halHints = linkedSetOf<String>()
        val propHints = linkedSetOf<String>()
        val configPaths = linkedSetOf<String>()
        val featureHints = linkedSetOf<String>()

        ZipInputStream(FileInputStream(apkFile).buffered()).use { zis ->
            while (true) {
                val entry = zis.nextEntry ?: break
                val name = entry.name
                when {
                    name == "AndroidManifest.xml" -> {
                        val data = readLimited(zis, 4 * 1024 * 1024)
                        manifest = AxmlManifestParser.parse(data)
                    }
                    name.startsWith("lib/") && name.endsWith(".so") -> {
                        embeddedLibs.add(name)
                    }
                    name.endsWith(".dex") -> {
                        scanStreamForHints(zis, dexLibHints, halHints, propHints, configPaths, featureHints, maxScanBytes = 32 * 1024 * 1024)
                    }
                    name.startsWith("assets/device_features/") && name.endsWith(".xml") -> {
                        val xmlText = readLimited(zis, 512 * 1024).toString(Charsets.UTF_8)
                        DeviceFeatureParser.parseCameraFlags(xmlText).forEach { flag ->
                            featureHints.add("${flag.name}=${flag.value}")
                        }
                        extractFromChunk(xmlText, dexLibHints, halHints, propHints, configPaths, featureHints)
                    }
                    (name.startsWith("assets/") || name.startsWith("res/raw/")) &&
                        isScannableTextAsset(name) -> {
                        scanStreamForHints(zis, dexLibHints, halHints, propHints, configPaths, featureHints, maxScanBytes = 4 * 1024 * 1024)
                    }
                }
                zis.closeEntry()
            }
        }

        return ApkInspectionResult(
            manifest = manifest,
            embeddedLibs = embeddedLibs.toList(),
            dexLibHints = dexLibHints.filter { isPlausibleNativeLibName(it) }.take(MAX_LIBS).toList(),
            halHints = halHints.take(MAX_HALS).toList(),
            propHints = propHints.take(MAX_PROPS).toList(),
            configPathHints = configPaths.take(MAX_CONFIGS).toList(),
            featureHints = featureHints.take(MAX_FEATURES).toList()
        )
    }

    /**
     * Valide qu'une chaîne issue du DEX ressemble réellement à un nom de bibliothèque native `.so`
     * et rejette les faux positifs (ex: `libdualcamera.png.so`, `libsupernight.mode.so`, `*_ratio.so`).
     */
    fun isPlausibleNativeLibName(rawName: String): Boolean {
        val name = rawName.substringAfterLast('/').trim()
        val lower = name.lowercase()
        if (!lower.startsWith("lib") || !lower.endsWith(".so")) return false
        if (name.length < 7 || name.length > 96) return false
        if (lower.contains("..")) return false
        val rejectedFragments = listOf(
            ".png.", ".jpg.", ".jpeg.", ".webp.", ".xml.", ".json.", ".txt.", ".ttf.",
            ".mode.", ".enabled.", ".checker.", ".raw.", ".config.", ".state.",
            "_ratio.so", "padding_x", "padding_y", "size_ratio", "availablelimit",
            "streamconfigurations", "watermark_padding", "watermark_size", "watermark_type"
        )
        if (rejectedFragments.any { lower.contains(it) }) return false
        val stem = lower.removeSuffix(".so")
        if (stem.contains('.')) {
            // Seuls les noms de type libcom.xiaomi.camera.*.so ou libvendor.*.so ou versions (libfoo.1.2.so) sont crédibles
            val looksValidDotted = stem.startsWith("libcom.") || stem.startsWith("libvendor.") ||
                stem.startsWith("libandroid.") || Regex(".*\\.\\d+").matches(stem)
            if (!looksValidDotted) return false
        }
        return true
    }

    /**
     * Analyse rapide d'un extrait texte (utilisable directement en tests unitaires).
     */
    fun scanTextForHints(text: String): ApkInspectionResult {
        val libs = linkedSetOf<String>()
        val hals = linkedSetOf<String>()
        val props = linkedSetOf<String>()
        val configs = linkedSetOf<String>()
        val features = linkedSetOf<String>()
        extractFromChunk(text, libs, hals, props, configs, features)
        return ApkInspectionResult(
            manifest = ParsedManifest(),
            embeddedLibs = emptyList(),
            dexLibHints = libs.filter { isPlausibleNativeLibName(it) }.toList(),
            halHints = hals.toList(),
            propHints = props.toList(),
            configPathHints = configs.toList(),
            featureHints = features.toList()
        )
    }

    private fun isScannableTextAsset(name: String): Boolean {
        val lower = name.lowercase()
        return lower.endsWith(".json") ||
            lower.endsWith(".xml") ||
            lower.endsWith(".txt") ||
            lower.endsWith(".cfg") ||
            lower.endsWith(".conf") ||
            lower.endsWith(".prop") ||
            lower.contains("feature") ||
            lower.contains("camera") ||
            lower.contains("lens")
    }

    private fun readLimited(zis: ZipInputStream, maxBytes: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(16 * 1024)
        var total = 0
        while (total < maxBytes) {
            val read = zis.read(buf, 0, minOf(buf.size, maxBytes - total))
            if (read <= 0) break
            out.write(buf, 0, read)
            total += read
        }
        return out.toByteArray()
    }

    private fun scanStreamForHints(
        zis: ZipInputStream,
        libs: MutableSet<String>,
        hals: MutableSet<String>,
        props: MutableSet<String>,
        configs: MutableSet<String>,
        features: MutableSet<String>,
        maxScanBytes: Int
    ) {
        val buf = ByteArray(64 * 1024)
        var overlap = ""
        var scanned = 0

        while (scanned < maxScanBytes) {
            val read = zis.read(buf)
            if (read <= 0) break
            scanned += read
            val sb = StringBuilder(read + overlap.length)
            sb.append(overlap)
            for (i in 0 until read) {
                val c = buf[i].toInt() and 0xFF
                sb.append(if (c in 32..126) c.toChar() else ' ')
            }
            val chunk = sb.toString()
            extractFromChunk(chunk, libs, hals, props, configs, features)
            overlap = if (chunk.length > 180) chunk.substring(chunk.length - 180) else chunk
        }
    }

    private fun extractFromChunk(
        chunk: String,
        libs: MutableSet<String>,
        hals: MutableSet<String>,
        props: MutableSet<String>,
        configs: MutableSet<String>,
        features: MutableSet<String>
    ) {
        if (libs.size < MAX_LIBS) {
            SO_REGEX.findAll(chunk).forEach { m ->
                val candidate = m.groupValues[1]
                if (isPlausibleNativeLibName(candidate)) libs.add(candidate)
            }
            LOAD_LIB_REGEX.findAll(chunk).forEach { m ->
                val shortName = m.groupValues[1]
                val dlName = m.groupValues[2]
                if (shortName.isNotBlank()) {
                    val normalized = if (shortName.startsWith("lib")) shortName else "lib$shortName"
                    val finalName = if (normalized.endsWith(".so")) normalized else "$normalized.so"
                    if (isPlausibleNativeLibName(finalName)) libs.add(finalName)
                }
                if (dlName.isNotBlank()) {
                    val finalName = dlName.substringAfterLast('/')
                    if (isPlausibleNativeLibName(finalName)) libs.add(finalName)
                }
            }
            RAW_CAM_LIB_REGEX.findAll(chunk).forEach { m ->
                val token = m.groupValues[1]
                if (token.length >= 6 && !token.contains("..")) {
                    val normalized = if (token.startsWith("lib")) token else "lib$token"
                    val finalName = if (normalized.endsWith(".so")) normalized else "$normalized.so"
                    if (isPlausibleNativeLibName(finalName)) libs.add(finalName)
                }
            }
        }
        if (hals.size < MAX_HALS) {
            HAL_REGEX.findAll(chunk).forEach { hals.add(it.groupValues[1]) }
        }
        if (props.size < MAX_PROPS) {
            PROP_REGEX.findAll(chunk).forEach { props.add(it.groupValues[1]) }
        }
        if (configs.size < MAX_CONFIGS) {
            CONFIG_PATH_REGEX.findAll(chunk).forEach { configs.add(it.groupValues[1]) }
        }
        if (features.size < MAX_FEATURES) {
            FEATURE_HINT_REGEX.findAll(chunk).forEach { features.add(it.groupValues[1]) }
        }
    }
}
