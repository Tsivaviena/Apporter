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
    val configPathHints: List<String>
)

/**
 * Inspecte une archive APK pour extraire :
 * - AndroidManifest.xml (via AxmlManifestParser)
 * - Bibliothèques natives embarquées (lib/ABI/...)
 * - Références DEX vers des .so, HALs caméra HIDL/AIDL, propriétés système et chemins /vendor/ ou /system/etc/.
 */
object ApkInspector {

    private val SO_REGEX = Regex("\\b(lib[a-zA-Z0-9_+.-]{2,64}\\.so)\\b")
    private val HAL_REGEX = Regex("\\b((?:android\\.hardware\\.camera|vendor\\.xiaomi\\.hardware\\.[a-z0-9_]+|vendor\\.qti\\.hardware\\.camera|vendor\\.mediatek\\.hardware\\.camera)[a-zA-Z0-9_@.-]*)\\b")
    private val PROP_REGEX = Regex("\\b((?:persist\\.vendor\\.camera|ro\\.product\\.mod_device|ro\\.miui\\.|ro\\.camera\\.|vendor\\.camera\\.)[a-zA-Z0-9_.-]{2,64})\\b")
    private val CONFIG_PATH_REGEX = Regex("(/(?:vendor|system|system_ext|product)/(?:etc|lib64|lib|framework)/[a-zA-Z0-9_./-]{3,90})")

    fun inspect(apkFile: File): ApkInspectionResult {
        var manifest = ParsedManifest()
        val embeddedLibs = linkedSetOf<String>()
        val dexLibHints = linkedSetOf<String>()
        val halHints = linkedSetOf<String>()
        val propHints = linkedSetOf<String>()
        val configPaths = linkedSetOf<String>()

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
                        // Scan ASCII/UTF-8 en streaming par fenêtre pour limiter la RAM
                        scanStreamForHints(zis, dexLibHints, halHints, propHints, configPaths)
                    }
                }
                zis.closeEntry()
            }
        }

        return ApkInspectionResult(
            manifest = manifest,
            embeddedLibs = embeddedLibs.toList(),
            dexLibHints = dexLibHints.take(160).toList(),
            halHints = halHints.take(80).toList(),
            propHints = propHints.take(100).toList(),
            configPathHints = configPaths.take(100).toList()
        )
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
        configs: MutableSet<String>
    ) {
        val buf = ByteArray(64 * 1024)
        var overlap = ""
        var scanned = 0
        val maxScan = 24 * 1024 * 1024 // plafond 24 Mo par dex pour rester réactif

        while (scanned < maxScan) {
            val read = zis.read(buf)
            if (read <= 0) break
            scanned += read
            // Garde uniquement les caractères imprimables ASCII pour matcher les chaînes DEX rapidement
            val sb = StringBuilder(read + overlap.length)
            sb.append(overlap)
            for (i in 0 until read) {
                val c = buf[i].toInt() and 0xFF
                sb.append(if (c in 32..126) c.toChar() else ' ')
            }
            val chunk = sb.toString()

            if (libs.size < 160) {
                SO_REGEX.findAll(chunk).forEach { libs.add(it.groupValues[1]) }
            }
            if (hals.size < 80) {
                HAL_REGEX.findAll(chunk).forEach { hals.add(it.groupValues[1]) }
            }
            if (props.size < 100) {
                PROP_REGEX.findAll(chunk).forEach { props.add(it.groupValues[1]) }
            }
            if (configs.size < 100) {
                CONFIG_PATH_REGEX.findAll(chunk).forEach { configs.add(it.groupValues[1]) }
            }

            overlap = if (chunk.length > 160) chunk.substring(chunk.length - 160) else chunk
        }
    }
}
