package com.example.core.parser

import com.example.domain.model.AnalysisLayer
import com.example.domain.model.CameraFeatureDiagnostic
import com.example.domain.model.DependencyItem
import com.example.domain.model.DependencyKind
import com.example.domain.model.MatchStatus
import java.util.Locale

data class DeviceFeatureFlag(
    val name: String,
    val type: String,
    val value: String
)

/**
 * Parse les fichiers XML de device_features et établit une matrice complète
 * des objectifs (ultra-wide, téléobjectif, macro, avant, aux) et modes MiuiCamera.
 */
object DeviceFeatureParser {

    private val BOOL_REGEX = Regex("<bool\\s+name=\"([^\"]+)\">\\s*([^<]+)\\s*</bool>", RegexOption.IGNORE_CASE)
    private val INT_REGEX = Regex("<integer\\s+name=\"([^\"]+)\">\\s*([^<]+)\\s*</integer>", RegexOption.IGNORE_CASE)
    private val STR_REGEX = Regex("<string\\s+name=\"([^\"]+)\">\\s*([^<]*)\\s*</string>", RegexOption.IGNORE_CASE)

    private val CAMERA_FLAG_KEYWORDS = listOf(
        "camera", "lens", "leica", "ultra", "wide", "tele", "macro", "bokeh",
        "portrait", "night", "watermark", "mialgo", "eis", "ois", "hdr",
        "8k", "4k", "slow", "motion", "video", "beauty", "ai_scene", "aux",
        "sensor", "flash", "front", "parallel", "sat", "zoom"
    )

    fun parseCameraFlags(xml: String): List<DeviceFeatureFlag> {
        val result = mutableListOf<DeviceFeatureFlag>()
        fun collect(regex: Regex, type: String) {
            regex.findAll(xml).forEach { m ->
                val name = m.groupValues[1].trim()
                val value = m.groupValues[2].trim()
                val lower = name.lowercase(Locale.ROOT)
                if (CAMERA_FLAG_KEYWORDS.any { lower.contains(it) }) {
                    result.add(DeviceFeatureFlag(name = name, type = type, value = value))
                }
            }
        }
        collect(BOOL_REGEX, "bool")
        collect(INT_REGEX, "int")
        collect(STR_REGEX, "string")
        return result.distinctBy { it.name }
    }

    /**
     * Génère le diagnostic par objectif & fonctionnalité caméra à partir de toutes
     * les dépendances croisées et des drapeaux device_features détectés.
     */
    fun buildFeatureDiagnostics(
        dependencies: List<DependencyItem>,
        featureFlags: List<String>
    ): List<CameraFeatureDiagnostic> {
        fun checkFeature(
            name: String,
            category: String,
            keywords: List<String>,
            flagKeywords: List<String> = keywords
        ): CameraFeatureDiagnostic {
            val matched = dependencies.filter { item ->
                val haystack = "${item.name} ${item.sourcePath} ${item.note} ${item.virtualContent.orEmpty()}".lowercase(Locale.ROOT)
                keywords.any { haystack.contains(it) }
            }
            val matchedFlags = featureFlags.filter { f ->
                val l = f.lowercase(Locale.ROOT)
                flagKeywords.any { l.contains(it) }
            }
            val missing = matched.count { it.status == MatchStatus.MISSING }
            val critical = matched.count { it.status == MatchStatus.CRITICAL_CONFLICT }
            val mismatch = matched.count { it.status == MatchStatus.MISMATCH }
            val total = matched.size + matchedFlags.size

            val status = when {
                total == 0 -> MatchStatus.EXTERNAL_REF
                critical > 0 -> MatchStatus.CRITICAL_CONFLICT
                missing > 0 && matched.none { it.status == MatchStatus.MATCH } -> MatchStatus.MISSING
                missing > 0 || mismatch > 0 -> MatchStatus.MISMATCH
                else -> MatchStatus.MATCH
            }
            val detail = buildString {
                if (total == 0) {
                    append("Aucune lib/config spécifique détectée — dépend du vendor cible.")
                } else {
                    append("${matched.size} élem.")
                    if (matchedFlags.isNotEmpty()) append(" • ${matchedFlags.size} flag(s)")
                    if (critical > 0) append(" • $critical critique(s)")
                    if (missing > 0) append(" • $missing manquant(s)")
                    if (mismatch > 0) append(" • $mismatch divergent(s)")
                }
            }
            return CameraFeatureDiagnostic(
                name = name,
                category = category,
                status = status,
                detail = detail,
                matchedCount = total
            )
        }

        val privappMissing = dependencies.any {
            it.kind == DependencyKind.PRIVAPP_PERMISSION && it.status == MatchStatus.MISSING
        }
        val auxPropFound = dependencies.any {
            it.kind == DependencyKind.SYSTEM_PROP &&
                (it.name.contains("aux.packagelist", true) || it.name.contains("privapp.list", true))
        }
        val halCount = dependencies.count { it.layer == AnalysisLayer.VINTF_HAL }

        return listOf(
            checkFeature("Caméra principale & capteurs", "Objectif", listOf("sensor", "camx", "chromatix", "mtkcam", "imgsensor", "camera.qcom")),
            checkFeature("Ultra grand-angle (UW)", "Objectif", listOf("ultra_wide", "ultrawide", "uw", "imx355", "ov8856", "s5k4h7", "wide")),
            checkFeature("Téléobjectif / Zoom / SAT", "Objectif", listOf("tele", "sat_", "zoom", "periscope", "optical", "ois")),
            checkFeature("Objectif Macro", "Objectif", listOf("macro", "supermacro")),
            checkFeature("Caméra avant / Selfie", "Objectif", listOf("front", "selfie", "face", "megvii", "arcsoft_beauty")),
            CameraFeatureDiagnostic(
                name = "Objectifs auxiliaires (multi-lens)",
                category = "Système",
                status = if (auxPropFound) MatchStatus.MATCH else MatchStatus.MISSING,
                detail = if (auxPropFound) {
                    "Propriétés aux.packagelist / privapp.list présentes pour débloquer tous les capteurs."
                } else {
                    "Recommandé : ajouter vendor.camera.aux.packagelist & persist.vendor.camera.privapp.list."
                },
                matchedCount = if (auxPropFound) 1 else 0
            ),
            checkFeature("Portrait, Bokeh & DualCam", "Mode", listOf("bokeh", "portrait", "dualcam", "depth", "mibokeh")),
            checkFeature("Nuit / SuperNight / HDR", "Mode", listOf("supernight", "night", "hdr", "mfnr", "lls", "lowlight")),
            checkFeature("Vidéo 4K/8K, 60fps & Ralenti", "Mode", listOf("media_codec", "media_profile", "8k", "slow", "highspeed", "hevc")),
            checkFeature("Stabilisation EIS / OIS", "Mode", listOf("eis", "ois", "gyro", "stabiliz", "vidhance")),
            checkFeature("Pipeline MiAlgo / AI / DSP", "Algorithme", listOf("mialgo", "rfsa", "adsp", "cdsp", "opencl", "snpe", "tflite", "qnn", "dlc")),
            checkFeature("Leica, Filigranes & Filtres", "Mode", listOf("leica", "watermark", "filter", "lut", "mivi", "cv_lens")),
            checkFeature("device_features XML", "Système", listOf("device_features"), listOf("camera", "support_")),
            CameraFeatureDiagnostic(
                name = "HAL / VINTF & Permissions",
                category = "Système",
                status = when {
                    privappMissing -> MatchStatus.CRITICAL_CONFLICT
                    halCount == 0 -> MatchStatus.EXTERNAL_REF
                    dependencies.any { it.layer == AnalysisLayer.VINTF_HAL && it.status == MatchStatus.MISSING } -> MatchStatus.MISSING
                    else -> MatchStatus.MATCH
                },
                detail = "$halCount entrées HAL/VINTF • privapp-permissions ${if (privappMissing) "MANQUANTES" else "OK"}",
                matchedCount = halCount
            )
        )
    }
}
