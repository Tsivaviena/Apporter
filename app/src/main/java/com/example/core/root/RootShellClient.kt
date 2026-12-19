package com.example.core.root

import com.example.domain.model.RootEnvironment
import com.example.domain.model.ToolStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.util.concurrent.TimeUnit

data class ShellResult(
    val exitCode: Int,
    val stdout: String,
    val stderr: String
) {
    val isSuccess: Boolean get() = exitCode == 0
}

/**
 * Exécuteur root strict (su obligatoire). Toutes les commandes sont échappées
 * proprement afin d'éviter toute injection shell via des noms de fichiers.
 */
class RootShellClient(
    private val onLog: ((tag: String, message: String, isError: Boolean) -> Unit)? = null
) {

    fun escapeShellArg(value: String): String {
        return "'" + value.replace("'", "'\\''") + "'"
    }

    suspend fun detectEnvironment(): RootEnvironment = withContext(Dispatchers.IO) {
        val idResult = exec("id", timeoutSeconds = 8, silent = true)
        if (!idResult.isSuccess || !idResult.stdout.contains("uid=0")) {
            val reason = when {
                idResult.stderr.isNotBlank() -> idResult.stderr.trim()
                idResult.stdout.isNotBlank() -> idResult.stdout.trim()
                else -> "Binaire su introuvable ou permission refusée."
            }
            return@withContext RootEnvironment(
                checking = false,
                isRooted = false,
                errorMessage = reason
            )
        }

        val magiskVer = exec("magisk -V 2>/dev/null || magisk -v 2>/dev/null || echo ''", silent = true)
            .stdout.trim()
        val androidVer = exec("getprop ro.build.version.release", silent = true).stdout.trim()
        val sdkInt = exec("getprop ro.build.version.sdk", silent = true).stdout.trim().toIntOrNull() ?: 0
        val abi = exec("getprop ro.product.cpu.abi", silent = true).stdout.trim()
        val seLinux = exec("getenforce 2>/dev/null || echo 'Inconnu'", silent = true).stdout.trim()

        val toolsToCheck = listOf(
            "toybox",
            "find",
            "sha256sum",
            "stat",
            "readelf",
            "unzip",
            "ls",
            "getprop",
            "cp",
            "chcon"
        )
        val tools = toolsToCheck.map { tool ->
            val check = exec("command -v $tool 2>/dev/null || toybox which $tool 2>/dev/null", silent = true)
            val path = check.stdout.lineSequence().firstOrNull()?.trim().orEmpty()
            ToolStatus(
                name = tool,
                available = check.isSuccess && path.isNotEmpty(),
                detail = if (path.isNotEmpty()) path else when (tool) {
                    "readelf" -> "Parseur ELF Kotlin intégré utilisé en relais"
                    "unzip" -> "ZipInputStream intégré utilisé en relais"
                    "sha256sum" -> "MessageDigest intégré utilisé en relais"
                    else -> "Absent"
                }
            )
        }

        RootEnvironment(
            checking = false,
            isRooted = true,
            idOutput = idResult.stdout.trim(),
            magiskVersion = magiskVer.ifEmpty { "KernelSU / APatch / su" },
            androidVersion = androidVer.ifEmpty { "?" },
            sdkInt = sdkInt,
            deviceAbi = abi.ifEmpty { "arm64-v8a" },
            seLinuxMode = seLinux.ifEmpty { "Inconnu" },
            tools = tools
        )
    }

    suspend fun exec(
        command: String,
        timeoutSeconds: Long = 25,
        silent: Boolean = false
    ): ShellResult = withContext(Dispatchers.IO) {
        if (!silent) {
            onLog?.invoke("SU", command, false)
        }
        try {
            val process = ProcessBuilder("su", "-c", command).start()
            val outBuffer = ByteArrayOutputStream()
            val errBuffer = ByteArrayOutputStream()

            val outThread = Thread {
                process.inputStream.copyTo(outBuffer)
            }
            val errThread = Thread {
                process.errorStream.copyTo(errBuffer)
            }
            outThread.start()
            errThread.start()

            val finished = process.waitFor(timeoutSeconds, TimeUnit.SECONDS)
            if (!finished) {
                process.destroyForcibly()
                outThread.join(500)
                errThread.join(500)
                val msg = "Délai dépassé (${timeoutSeconds}s) pour: $command"
                if (!silent) onLog?.invoke("SU", msg, true)
                return@withContext ShellResult(124, outBuffer.toString("UTF-8"), msg)
            }

            outThread.join(2000)
            errThread.join(2000)
            val exitCode = process.exitValue()
            val stdout = outBuffer.toString("UTF-8")
            val stderr = errBuffer.toString("UTF-8")
            if (exitCode != 0 && !silent && stderr.isNotBlank()) {
                onLog?.invoke("SU", stderr.trim().take(240), true)
            }
            ShellResult(exitCode, stdout, stderr)
        } catch (e: Exception) {
            val msg = e.message ?: "Impossible de lancer su"
            if (!silent) onLog?.invoke("SU", msg, true)
            ShellResult(-1, "", msg)
        }
    }

    suspend fun fileExists(path: String): Boolean {
        val esc = escapeShellArg(path)
        return exec("[ -f $esc ] && echo 1 || echo 0", silent = true).stdout.trim() == "1"
    }

    suspend fun dirExists(path: String): Boolean {
        val esc = escapeShellArg(path)
        return exec("[ -d $esc ] && echo 1 || echo 0", silent = true).stdout.trim() == "1"
    }

    suspend fun fileSize(path: String): Long {
        val esc = escapeShellArg(path)
        val out = exec("stat -c %s $esc 2>/dev/null || wc -c < $esc 2>/dev/null", silent = true)
            .stdout.trim()
        return out.lineSequence().firstOrNull()?.trim()?.toLongOrNull() ?: 0L
    }

    suspend fun sha256(path: String): String {
        val esc = escapeShellArg(path)
        val out = exec("sha256sum $esc 2>/dev/null", timeoutSeconds = 20, silent = true)
            .stdout.trim()
        return out.split(Regex("\\s+")).firstOrNull()?.lowercase()?.takeIf { it.length == 64 }.orEmpty()
    }

    suspend fun seContext(path: String): String {
        val esc = escapeShellArg(path)
        val out = exec("ls -Zd $esc 2>/dev/null", silent = true).stdout.trim()
        return out.split(Regex("\\s+")).firstOrNull()?.takeIf { it.contains(":object_r:") || it.contains(":") }.orEmpty()
    }

    suspend fun readTextFile(path: String, maxBytes: Int = 512 * 1024): String? {
        val esc = escapeShellArg(path)
        val res = exec("head -c $maxBytes $esc 2>/dev/null", timeoutSeconds = 15, silent = true)
        return if (res.isSuccess) res.stdout else null
    }

    /**
     * Lit les premiers [maxBytes] octets d'un fichier via su (utile pour les en-têtes ELF).
     */
    suspend fun readBytes(path: String, maxBytes: Int = 1024 * 1024): ByteArray? = withContext(Dispatchers.IO) {
        val esc = escapeShellArg(path)
        try {
            val process = ProcessBuilder("su", "-c", "head -c $maxBytes $esc").start()
            val out = ByteArrayOutputStream()
            val buf = ByteArray(16 * 1024)
            val ins: InputStream = process.inputStream
            while (true) {
                val read = ins.read(buf)
                if (read <= 0) break
                out.write(buf, 0, read)
            }
            val ok = process.waitFor(20, TimeUnit.SECONDS)
            if (!ok) {
                process.destroyForcibly()
                return@withContext null
            }
            if (process.exitValue() == 0 && out.size() > 0) out.toByteArray() else null
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Copie un fichier via su vers un fichier local contrôlé par l'application (cache/staging).
     */
    suspend fun copyToLocalFile(remotePath: String, destination: File): Boolean = withContext(Dispatchers.IO) {
        val parent = destination.parentFile
        if (parent != null && !parent.exists()) {
            parent.mkdirs()
        }
        val esc = escapeShellArg(remotePath)
        try {
            val process = ProcessBuilder("su", "-c", "cat $esc").start()
            val errBuf = ByteArrayOutputStream()
            val errThread = Thread { process.errorStream.copyTo(errBuf) }
            errThread.start()
            FileOutputStream(destination).use { fos ->
                process.inputStream.copyTo(fos, bufferSize = 64 * 1024)
            }
            val ok = process.waitFor(120, TimeUnit.SECONDS)
            errThread.join(1000)
            if (!ok) {
                process.destroyForcibly()
                destination.delete()
                return@withContext false
            }
            if (process.exitValue() == 0 && destination.exists()) {
                true
            } else {
                destination.delete()
                false
            }
        } catch (_: Exception) {
            destination.delete()
            false
        }
    }

    /**
     * Liste récursivement des fichiers sous [rootDir] matching optionnel [pattern].
     */
    suspend fun findFiles(rootDir: String, maxDepth: Int = 5, namePattern: String? = null): List<String> {
        if (rootDir.isBlank()) return emptyList()
        val escRoot = escapeShellArg(rootDir.trimEnd('/'))
        val nameClause = if (!namePattern.isNullOrBlank()) {
            "-name ${escapeShellArg(namePattern)}"
        } else {
            ""
        }
        val cmd = "find $escRoot -maxdepth $maxDepth -type f $nameClause 2>/dev/null"
        val res = exec(cmd, timeoutSeconds = 30, silent = true)
        return res.stdout.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .toList()
    }

    /**
     * Liste récursivement les fichiers réguliers ET les liens symboliques (`-type f -o -type l`).
     * Indispensable pour `/system/app/miui/lib/arm64/` et `/system/priv-app/<App>/lib/arm64/`
     * où MIUI stocke souvent des symlinks vers `/system/lib64/` ou `/vendor/lib64/`.
     */
    suspend fun findFilesAndSymlinks(rootDir: String, maxDepth: Int = 5, namePattern: String? = null): List<String> {
        if (rootDir.isBlank()) return emptyList()
        val escRoot = escapeShellArg(rootDir.trimEnd('/'))
        val nameClause = if (!namePattern.isNullOrBlank()) {
            "-name ${escapeShellArg(namePattern)}"
        } else {
            ""
        }
        val cmd = "find $escRoot -maxdepth $maxDepth \\( -type f -o -type l \\) $nameClause 2>/dev/null"
        val res = exec(cmd, timeoutSeconds = 30, silent = true)
        return res.stdout.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct()
            .toList()
    }

    suspend fun isSymlink(path: String): Boolean {
        val esc = escapeShellArg(path)
        return exec("[ -L $esc ] && echo 1 || echo 0", silent = true).stdout.trim() == "1"
    }

    suspend fun resolveSymlink(path: String): String {
        val esc = escapeShellArg(path)
        val out = exec("readlink $esc 2>/dev/null || readlink -f $esc 2>/dev/null", silent = true).stdout.trim()
        return out.lineSequence().firstOrNull()?.trim().orEmpty()
    }

    suspend fun fileExistsOrSymlink(path: String): Boolean {
        val esc = escapeShellArg(path)
        return exec("[ -e $esc -o -L $esc ] && echo 1 || echo 0", silent = true).stdout.trim() == "1"
    }

    /**
     * Récupère une carte (chemin relatif -> taille) pour accélérer la comparaison croisée.
     * Inclut également les liens symboliques `.so` (avec taille 0 ou celle de la cible résolue).
     */
    suspend fun listFilesWithSizes(rootDir: String, maxDepth: Int = 4, namePattern: String = "*.so"): Map<String, Long> {
        val escRoot = escapeShellArg(rootDir.trimEnd('/'))
        val cmd = "find $escRoot -maxdepth $maxDepth \\( -type f -o -type l \\) -name ${escapeShellArg(namePattern)} -exec stat -L -c '%s|%n' {} + 2>/dev/null"
        val res = exec(cmd, timeoutSeconds = 40, silent = true)
        val map = LinkedHashMap<String, Long>()
        val prefix = rootDir.trimEnd('/') + "/"
        res.stdout.lineSequence().forEach { line ->
            val sep = line.indexOf('|')
            if (sep > 0) {
                val size = line.substring(0, sep).trim().toLongOrNull() ?: 0L
                val path = line.substring(sep + 1).trim()
                if (path.startsWith(prefix)) {
                    map[path.removePrefix(prefix)] = size
                }
            }
        }
        if (map.isEmpty()) {
            // Repli sans -L si toybox stat rejette -L ou si un lien est cassé
            val fallbackCmd = "find $escRoot -maxdepth $maxDepth \\( -type f -o -type l \\) -name ${escapeShellArg(namePattern)} -exec stat -c '%s|%n' {} + 2>/dev/null"
            val fbRes = exec(fallbackCmd, timeoutSeconds = 40, silent = true)
            fbRes.stdout.lineSequence().forEach { line ->
                val sep = line.indexOf('|')
                if (sep > 0) {
                    val size = line.substring(0, sep).trim().toLongOrNull() ?: 0L
                    val path = line.substring(sep + 1).trim()
                    if (path.startsWith(prefix)) {
                        map[path.removePrefix(prefix)] = size
                    }
                }
            }
        }
        return map
    }

    suspend fun copyLocalFileViaRoot(localFile: File, targetPath: String, mode: String = "0644"): Boolean {
        val escSrc = escapeShellArg(localFile.absolutePath)
        val escDst = escapeShellArg(targetPath)
        val parentDir = targetPath.substringBeforeLast('/', "/")
        val escParent = escapeShellArg(parentDir)
        val res = exec("mkdir -p $escParent && cp -f $escSrc $escDst && chmod $mode $escDst", timeoutSeconds = 60)
        return res.isSuccess
    }
}
