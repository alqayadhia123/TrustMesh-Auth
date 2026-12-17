package com.trustmesh.auth.core.crypto

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.os.Build
import com.trustmesh.auth.core.model.ApkIdentityInfo
import java.io.ByteArrayInputStream
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

object ApkIdentityInspector {

  fun inspect(context: Context): ApkIdentityInfo {
    val packageManager = context.packageManager
    val packageName = context.packageName
    val isDebuggable = (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0

    val packageInfo =
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        packageManager.getPackageInfo(
          packageName,
          PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()),
        )
      } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
        @Suppress("DEPRECATION")
        packageManager.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
      } else {
        @Suppress("DEPRECATION")
        packageManager.getPackageInfo(packageName, PackageManager.GET_SIGNATURES)
      }

    val versionName = packageInfo.versionName ?: "0.0.0"
    val versionCode =
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
        packageInfo.longVersionCode
      } else {
        @Suppress("DEPRECATION")
        packageInfo.versionCode.toLong()
      }

    val signatures: List<Signature> =
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
        val signingInfo = packageInfo.signingInfo
        when {
          signingInfo == null -> emptyList()
          signingInfo.hasMultipleSigners() -> signingInfo.apkContentsSigners.toList()
          else -> signingInfo.signingCertificateHistory.toList()
        }
      } else {
        @Suppress("DEPRECATION")
        packageInfo.signatures?.toList().orEmpty()
      }

    val digests = signatures.map { sig -> sha256Hex(sig.toByteArray()) }
    val primarySubjectDn =
      signatures.firstOrNull()?.let { parseSubjectDn(it.toByteArray()) }
        ?: "Unavailable (no APK signing certificate returned by PackageManager)"

    val isDebugCert =
      primarySubjectDn.contains("CN=Android Debug", ignoreCase = true) ||
        primarySubjectDn.contains("O=Android", ignoreCase = true) && isDebuggable

    return ApkIdentityInfo(
      applicationId = packageName,
      versionName = versionName,
      versionCode = versionCode,
      primarySigningCertSha256 = digests.firstOrNull().orEmpty(),
      allSigningCertSha256 = digests,
      signingSubjectDn = primarySubjectDn,
      isDebuggableFlag = isDebuggable,
      isDebugCertificateSubject = isDebugCert,
    )
  }

  fun sha256Hex(bytes: ByteArray): String {
    val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
    return digest.joinToString("") { "%02x".format(it) }
  }

  private fun parseSubjectDn(certBytes: ByteArray): String? =
    try {
      val factory = CertificateFactory.getInstance("X.509")
      val cert = factory.generateCertificate(ByteArrayInputStream(certBytes)) as X509Certificate
      cert.subjectX500Principal.name
    } catch (_: Exception) {
      null
    }
}
