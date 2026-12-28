from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional


class AnalysisLayer(str, Enum):
    APK_FRAMEWORK = "APK_FRAMEWORK"
    ELF_LIB = "ELF_LIB"
    VINTF_HAL = "VINTF_HAL"
    CONFIG_XML = "CONFIG_XML"
    SELINUX = "SELINUX"

    @property
    def label(self) -> str:
        return {
            AnalysisLayer.APK_FRAMEWORK: "APKs MIUI & Framework",
            AnalysisLayer.ELF_LIB: "Libs ELF & symlinks",
            AnalysisLayer.VINTF_HAL: "HAL / VINTF & init.rc",
            AnalysisLayer.CONFIG_XML: "XML, permissions & props",
            AnalysisLayer.SELINUX: "SELinux & fs_config",
        }[self]


class MatchStatus(str, Enum):
    CRITICAL_CONFLICT = "CRITICAL_CONFLICT"
    MISSING = "MISSING"
    MISMATCH = "MISMATCH"
    PROTECTED_TARGET = "PROTECTED_TARGET"
    EXTERNAL_REF = "EXTERNAL_REF"
    MATCH = "MATCH"

    @property
    def label(self) -> str:
        return {
            MatchStatus.CRITICAL_CONFLICT: "Critique",
            MatchStatus.MISSING: "Manquant",
            MatchStatus.MISMATCH: "Divergent",
            MatchStatus.PROTECTED_TARGET: "Protégé cible",
            MatchStatus.EXTERNAL_REF: "Réf. système",
            MatchStatus.MATCH: "Identique",
        }[self]

    @property
    def priority(self) -> int:
        return {
            MatchStatus.CRITICAL_CONFLICT: 0,
            MatchStatus.MISSING: 1,
            MatchStatus.PROTECTED_TARGET: 2,
            MatchStatus.MISMATCH: 3,
            MatchStatus.EXTERNAL_REF: 4,
            MatchStatus.MATCH: 5,
        }[self]


class RiskLevel(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def label(self) -> str:
        return {
            RiskLevel.CRITICAL: "Critique",
            RiskLevel.HIGH: "Élevé",
            RiskLevel.MEDIUM: "Moyen",
            RiskLevel.LOW: "Faible",
        }[self]


class ExportDisposition(str, Enum):
    INCLUDE_IN_MAGISK = "INCLUDE_IN_MAGISK"
    EXTRACT_REFERENCE_ONLY = "EXTRACT_REFERENCE_ONLY"
    ALREADY_MATCH = "ALREADY_MATCH"
    EXCLUDED_NOISE = "EXCLUDED_NOISE"

    @property
    def label(self) -> str:
        return {
            ExportDisposition.INCLUDE_IN_MAGISK: "Inclus (Magisk + ROM)",
            ExportDisposition.EXTRACT_REFERENCE_ONLY: "Extrait en reference_only",
            ExportDisposition.ALREADY_MATCH: "Déjà identique sur cible",
            ExportDisposition.EXCLUDED_NOISE: "Bruit filtré",
        }[self]


class DependencyKind(str, Enum):
    CAMERA_APK = "CAMERA_APK"
    MIUI_COMPANION_APK = "MIUI_COMPANION_APK"
    FRAMEWORK_RES_APK = "FRAMEWORK_RES_APK"
    FRAMEWORK_JAR = "FRAMEWORK_JAR"
    SIBLING_LIB = "SIBLING_LIB"
    APK_EMBEDDED_LIB = "APK_EMBEDDED_LIB"
    ELF_LIBRARY = "ELF_LIBRARY"
    SENSOR_MODULE = "SENSOR_MODULE"
    NATIVE_PLUGIN = "NATIVE_PLUGIN"
    DSP_FIRMWARE = "DSP_FIRMWARE"
    HW_BINARY = "HW_BINARY"
    VINTF_MANIFEST = "VINTF_MANIFEST"
    INIT_RC = "INIT_RC"
    PRIVAPP_PERMISSION = "PRIVAPP_PERMISSION"
    SYSCONFIG = "SYSCONFIG"
    PUBLIC_LIBRARIES = "PUBLIC_LIBRARIES"
    DEVICE_FEATURE_XML = "DEVICE_FEATURE_XML"
    TUNING_DATA = "TUNING_DATA"
    CAMERA_CONFIG = "CAMERA_CONFIG"
    OVERLAY_RRO = "OVERLAY_RRO"
    MEDIA_CODEC = "MEDIA_CODEC"
    SYSTEM_PROP = "SYSTEM_PROP"
    SELINUX_RULE = "SELINUX_RULE"
    FS_CONFIG_ENTRY = "FS_CONFIG_ENTRY"

    @property
    def label(self) -> str:
        return {
            DependencyKind.CAMERA_APK: "APK caméra principale",
            DependencyKind.MIUI_COMPANION_APK: "APK MIUI compagne",
            DependencyKind.FRAMEWORK_RES_APK: "APK framework / ressources",
            DependencyKind.FRAMEWORK_JAR: "Framework JAR",
            DependencyKind.SIBLING_LIB: "Lib dossier APK",
            DependencyKind.APK_EMBEDDED_LIB: "Lib interne APK",
            DependencyKind.ELF_LIBRARY: "Lib native .so",
            DependencyKind.SENSOR_MODULE: "Module capteur / lens",
            DependencyKind.NATIVE_PLUGIN: "Plugin caméra .so",
            DependencyKind.DSP_FIRMWARE: "DSP / Hexagon / AI",
            DependencyKind.HW_BINARY: "Binaire HAL",
            DependencyKind.VINTF_MANIFEST: "Manifest VINTF",
            DependencyKind.INIT_RC: "Script init.rc",
            DependencyKind.PRIVAPP_PERMISSION: "Privapp permissions",
            DependencyKind.SYSCONFIG: "Sysconfig XML",
            DependencyKind.PUBLIC_LIBRARIES: "Public libraries",
            DependencyKind.DEVICE_FEATURE_XML: "Device features XML",
            DependencyKind.TUNING_DATA: "Calibration / Tuning",
            DependencyKind.CAMERA_CONFIG: "Config caméra",
            DependencyKind.OVERLAY_RRO: "Overlay RRO",
            DependencyKind.MEDIA_CODEC: "Media / Codec vidéo",
            DependencyKind.SYSTEM_PROP: "Propriété sys/vendor",
            DependencyKind.SELINUX_RULE: "Règle / contexte SELinux",
            DependencyKind.FS_CONFIG_ENTRY: "Entrée fs_config",
        }[self]


class ExtractionMode(str, Enum):
    EXHAUSTIVE_SAFE = "EXHAUSTIVE_SAFE"
    EXHAUSTIVE_FULL = "EXHAUSTIVE_FULL"

    @property
    def label(self) -> str:
        return {
            ExtractionMode.EXHAUSTIVE_SAFE: "Exhaustif sécurisé (recommandé)",
            ExtractionMode.EXHAUSTIVE_FULL: "Exhaustif intégral (inclure aussi les divergents)",
        }[self]


class BootloopVerdict(str, Enum):
    SAFE = "SAFE"
    CAUTION = "CAUTION"
    RISKY = "RISKY"

    @property
    def label(self) -> str:
        return {
            BootloopVerdict.SAFE: "SÛR — Sans risque de bootloop",
            BootloopVerdict.CAUTION: "PRUDENCE — Vérifier les points signalés",
            BootloopVerdict.RISKY: "RISQUÉ — Conflits critiques détectés",
        }[self]


class SocFamily(str, Enum):
    QUALCOMM = "Qualcomm Snapdragon"
    MEDIATEK = "MediaTek Dimensity / Helio"
    EXYNOS = "Samsung Exynos"
    TENSOR = "Google Tensor"
    UNKNOWN = "Plateforme inconnue"


class TargetOem(str, Enum):
    XIAOMI = "Xiaomi / MIUI / HyperOS"
    SAMSUNG = "Samsung / OneUI"
    OPPO_REALME = "Oppo / Realme / OnePlus"
    HUAWEI = "Huawei / Honor"
    GENERIC = "Générique / AOSP"


@dataclass
class FsConfigEntry:
    path: str
    uid: str = "0"
    gid: str = "0"
    mode: str = "0644"
    capabilities: str = ""
    raw_line: str = ""


@dataclass
class FileContextRule:
    pattern: str
    context: str
    raw_line: str = ""
    is_regex: bool = False


@dataclass
class RomProject:
    root_path: str
    is_valid: bool = False
    is_sar: bool = False
    partitions: Dict[str, str] = field(default_factory=dict)
    config_dir: str = ""
    fs_configs: Dict[str, FsConfigEntry] = field(default_factory=dict)
    file_contexts: List[FileContextRule] = field(default_factory=list)
    has_fs_config: bool = False
    has_file_contexts: bool = False
    device: str = ""
    platform: str = ""
    model: str = ""
    brand: str = ""
    android_version: str = ""
    sdk_int: int = 0
    abi: str = "arm64-v8a"
    build_props: Dict[str, str] = field(default_factory=dict)
    detected_camera_apks: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    @property
    def summary_label(self) -> str:
        dev = self.device or "?"
        plat = self.platform or "?"
        ver = f"Android {self.android_version}" if self.android_version else "Android ?"
        return f"{dev} ({plat}) • {ver} • {self.abi}"


@dataclass
class ApkPackageProfile:
    path: str
    partition: str
    rel_path: str
    category: str = "MIUI_COMPANION_APK"
    package_name: str = ""
    version_name: str = ""
    version_code: int = 0
    shared_user_id: str = ""
    size_bytes: int = 0
    is_privileged: bool = False
    exists: bool = True
    error: Optional[str] = None
    role_label: str = ""
    role_description: str = ""
    role_criticality: str = "REQUIS"
    discovered_from: List[str] = field(default_factory=list)
    discovery_reasons: List[str] = field(default_factory=list)
    collision_warning: str = ""
    uses_libraries: List[str] = field(default_factory=list)
    uses_native_libraries: List[str] = field(default_factory=list)
    permissions: List[str] = field(default_factory=list)
    defined_permissions: List[str] = field(default_factory=list)
    provider_authorities: List[str] = field(default_factory=list)
    intent_actions: List[str] = field(default_factory=list)
    embedded_libs: List[str] = field(default_factory=list)
    sibling_libs: List[str] = field(default_factory=list)
    symlinks_resolved: Dict[str, str] = field(default_factory=dict)
    arsc_packages: List[str] = field(default_factory=list)
    dex_lib_hints: List[str] = field(default_factory=list)
    dex_pkg_hints: List[str] = field(default_factory=list)
    hal_hints: List[str] = field(default_factory=list)
    prop_hints: List[str] = field(default_factory=list)
    config_path_hints: List[str] = field(default_factory=list)
    feature_hints: List[str] = field(default_factory=list)


@dataclass
class DependencyRecord:
    id: str
    name: str
    layer: AnalysisLayer
    kind: DependencyKind
    status: MatchStatus
    risk: RiskLevel
    partition: str = "system"
    source_path: str = ""
    target_path: str = ""
    magisk_rel_path: str = ""
    rom_rel_path: str = ""
    source_size: int = 0
    target_size: int = 0
    source_sha256: str = ""
    target_sha256: str = ""
    abi: str = ""
    uid: str = "0"
    gid: str = "0"
    file_mode: str = "0644"
    capabilities: str = ""
    se_context: str = ""
    se_context_source: str = ""
    is_symlink: bool = False
    symlink_target: str = ""
    required_by: List[str] = field(default_factory=list)
    dt_needed: List[str] = field(default_factory=list)
    discovery_reason: str = ""
    disposition: ExportDisposition = ExportDisposition.INCLUDE_IN_MAGISK
    decision_label: str = ""
    decision_reason: str = ""
    included: bool = True
    virtual_content: Optional[str] = None
    note: str = ""


@dataclass
class CameraFeatureDiagnostic:
    name: str
    category: str
    status: MatchStatus
    detail: str
    matched_count: int = 0


@dataclass
class ModuleConfig:
    module_id: str = "miui_camera_port"
    module_name: str = "MiuiCamera Port"
    version: str = "v1.0"
    version_code: int = 100
    author: str = "MagiskPort Studio"
    description: str = "Portage exhaustif MiuiCamera avec APKs MIUI, framework, libs ELF/symlinks, VINTF et règles SELinux vérifiées."
    output_dir: str = ""
    extraction_mode: ExtractionMode = ExtractionMode.EXHAUSTIVE_SAFE
    include_post_fs_resetprop: bool = False
    export_magisk_zip: bool = True
    export_rom_tree: bool = True
    export_reference_only: bool = True
    export_reports: bool = True


@dataclass
class PortingReport:
    project_name: str = "Portage MiuiCamera"
    created_at: str = ""
    source_root: str = ""
    target_root: str = ""
    extraction_mode: ExtractionMode = ExtractionMode.EXHAUSTIVE_SAFE
    source_summary: str = ""
    target_summary: str = ""
    platform_comparison: str = ""
    detected_soc: str = SocFamily.UNKNOWN.value
    detected_oem: str = TargetOem.GENERIC.value
    same_platform: bool = False
    readiness_score: int = 0
    bootloop_verdict: BootloopVerdict = BootloopVerdict.CAUTION
    verdict_reasons: List[str] = field(default_factory=list)
    decision_actions: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    filtered_noise_count: int = 0
    transitive_passes: int = 0
    apk_profiles: List[ApkPackageProfile] = field(default_factory=list)
    dependencies: List[DependencyRecord] = field(default_factory=list)
    feature_diagnostics: List[CameraFeatureDiagnostic] = field(default_factory=list)
    device_feature_flags: List[str] = field(default_factory=list)
    replace_paths: List[str] = field(default_factory=list)
    module_prop: str = ""
    customize_sh: str = ""
    system_prop: str = ""
    sepolicy_rule: str = ""
    fs_config_patch: str = ""
    file_contexts_patch: str = ""
    build_prop_patch: str = ""
    sepolicy_notes_te: str = ""
    exported_zip_path: str = ""
    exported_zip_sha256: str = ""
    exported_zip_size: int = 0
    exported_rom_tree_dir: str = ""
    exported_report_txt: str = ""
    exported_report_json: str = ""
    exported_report_html: str = ""

    def counts(self) -> Dict[str, int]:
        return {
            "total": len(self.dependencies),
            "included_magisk": sum(1 for d in self.dependencies if d.included and d.disposition != ExportDisposition.ALREADY_MATCH),
            "reference_only": sum(1 for d in self.dependencies if d.disposition == ExportDisposition.EXTRACT_REFERENCE_ONLY),
            "critical": sum(1 for d in self.dependencies if d.status == MatchStatus.CRITICAL_CONFLICT),
            "missing": sum(1 for d in self.dependencies if d.status == MatchStatus.MISSING),
            "mismatch": sum(1 for d in self.dependencies if d.status == MatchStatus.MISMATCH),
            "protected": sum(1 for d in self.dependencies if d.status == MatchStatus.PROTECTED_TARGET),
            "match": sum(1 for d in self.dependencies if d.status == MatchStatus.MATCH),
            "apks_total": len(self.apk_profiles),
            "filtered_noise": self.filtered_noise_count,
        }
