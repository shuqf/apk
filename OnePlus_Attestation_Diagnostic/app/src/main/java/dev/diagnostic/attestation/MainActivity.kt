package dev.diagnostic.attestation

import android.app.Activity
import android.os.Bundle
import android.content.Intent
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.graphics.Typeface
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import org.bouncycastle.asn1.*
import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Date

class MainActivity : Activity() {
    private val alias = "op10t_attestation_diagnostic_temp"
    private lateinit var output: TextView
    private lateinit var runButton: Button
    private lateinit var exportButton: Button
    private var report = ""

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(24, 24, 24, 24)
        }
        root.addView(TextView(this).apply {
            text = "OnePlus Attestation Diagnostic"
            textSize = 22f
            typeface = Typeface.DEFAULT_BOLD
        })
        root.addView(TextView(this).apply {
            text = "Android Keystore / KeyMint hardware key-attestation test"
            textSize = 13f
            setPadding(0, 8, 0, 16)
        })
        runButton = Button(this).apply {
            text = "Run attestation test"
            setOnClickListener { runDiagnostic() }
        }
        root.addView(runButton)
        exportButton = Button(this).apply {
            text = "Export report"
            isEnabled = false
            setOnClickListener { exportReport() }
        }
        root.addView(exportButton)
        output = TextView(this).apply {
            textSize = 13f
            typeface = Typeface.MONOSPACE
            text = "Ready. Press Run to generate a temporary diagnostic key.\n"
            setTextIsSelectable(true)
            setPadding(0, 16, 0, 24)
        }
        val scroll = ScrollView(this).apply { addView(output) }
        root.addView(scroll, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f
        ))
        setContentView(root)
    }

    private fun runDiagnostic() {
        runButton.isEnabled = false
        exportButton.isEnabled = false
        output.text = "Running…\n"
        Thread {
            val result = try { performTest() } catch (t: Throwable) {
                "RESULT: ERROR\n${t.javaClass.name}: ${t.message}\n\n" +
                    "This alone does not prove factory attestation credentials are damaged."
            }
            runOnUiThread {
                report = result
                output.text = result
                runButton.isEnabled = true
                exportButton.isEnabled = true
            }
        }.start()
    }

    private fun performTest(): String {
        val sb = StringBuilder()
        fun line(s: String = "") { sb.append(s).append('\n') }
        line("ONEPLUS ATTESTATION DIAGNOSTIC")
        line("Time: ${Date()}")
        line("Android: ${android.os.Build.VERSION.RELEASE} (SDK ${android.os.Build.VERSION.SDK_INT})")
        line("Device: ${android.os.Build.MANUFACTURER} ${android.os.Build.MODEL}")
        line("Build: ${android.os.Build.DISPLAY}")
        line("Fingerprint: ${android.os.Build.FINGERPRINT}")
        line()

        val ks = KeyStore.getInstance("AndroidKeyStore")
        ks.load(null)
        if (ks.containsAlias(alias)) ks.deleteEntry(alias)
        val challenge = ("OP10T-DIAG-" + System.currentTimeMillis())
            .toByteArray(StandardCharsets.UTF_8)
        val generator = KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore"
        )
        val spec = KeyGenParameterSpec.Builder(
            alias, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setAttestationChallenge(challenge)
            .build()
        generator.initialize(spec)
        val pair = generator.generateKeyPair()
        line("Key generation: SUCCESS")
        line("Algorithm: EC secp256r1")
        line("Attestation challenge: ${challenge.toString(StandardCharsets.UTF_8)}")

        try {
            val chain = ks.getCertificateChain(alias)
                ?: throw IllegalStateException("Keystore returned no certificate chain")
            line("Certificate chain length: ${chain.size}")
            val certs = chain.mapNotNull { it as? X509Certificate }
            certs.forEachIndexed { index, cert ->
                line()
                line("CERTIFICATE #${index + 1}")
                line("Subject: ${cert.subjectX500Principal.name}")
                line("Issuer: ${cert.issuerX500Principal.name}")
                line("Serial (hex): ${cert.serialNumber.toString(16)}")
                line("Not before: ${cert.notBefore}")
                line("Not after: ${cert.notAfter}")
                line("Signature: ${cert.sigAlgName}")
                line("SHA-256: ${sha256(cert.encoded)}")
                try { cert.checkValidity(); line("Validity now: VALID") }
                catch (e: Exception) { line("Validity now: ${e.message}") }
                if (index < certs.lastIndex) {
                    try {
                        cert.verify(certs[index + 1].publicKey)
                        line("Signature by next certificate: VALID")
                    } catch (e: Exception) {
                        line("Signature by next certificate: FAILED (${e.message})")
                    }
                }
            }
            val oid = "1.3.6.1.4.1.11129.2.1.17"
            val attCert = certs.firstOrNull { it.getExtensionValue(oid) != null }
            if (attCert == null) line("Android Key Attestation extension: NOT FOUND")
            else {
                line("Android Key Attestation extension: FOUND")
                parseExtension(attCert.getExtensionValue(oid)!!, challenge, sb)
            }
        } catch (e: Exception) {
            line("Certificate inspection failed: ${e.javaClass.simpleName}: ${e.message}")
        }

        val data = "attestation-diagnostic-self-test".toByteArray()
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(pair.private); signer.update(data)
        val signature = signer.sign()
        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(pair.public); verifier.update(data)
        line()
        line("Test-key signing operation: ${if (verifier.verify(signature)) "SUCCESS" else "FAILED"}")
        line()
        line("IMPORTANT")
        line("- This tests a newly generated key, not the factory attestation key or Keybox.")
        line("- It does not validate Google's current attestation roots or revocation list.")
        line("- A successful result does not guarantee Play Integrity or Engineering Mode passes.")
        line("Temporary key cleanup: " +
            runCatching { ks.deleteEntry(alias); "SUCCESS" }.getOrElse { "FAILED: ${it.message}" })
        return sb.toString()
    }

    private fun parseExtension(wrapped: ByteArray, challenge: ByteArray, sb: StringBuilder) {
        fun line(s: String) { sb.append(s).append('\n') }
        try {
            val outer = ASN1Primitive.fromByteArray(wrapped) as ASN1OctetString
            val seq = ASN1Primitive.fromByteArray(outer.octets) as ASN1Sequence
            fun tagged(tag: Int): ASN1TaggedObject? =
                (0 until seq.size()).mapNotNull { i ->
                    seq.getObjectAt(i).toASN1Primitive() as? ASN1TaggedObject
                }.firstOrNull { it.tagNo == tag }
            fun int(tag: Int): Int? = tagged(tag)?.let {
                ASN1Integer.getInstance(it, true).value.toInt()
            }
            val actual = tagged(4)?.let { ASN1OctetString.getInstance(it, true).octets }
            fun level(v: Int?) = when (v) {
                0 -> "Software"; 1 -> "TrustedEnvironment (TEE)"
                2 -> "StrongBox"; else -> "Unknown"
            }
            line("Attestation version: ${int(0) ?: "unknown"}")
            line("Attestation security level: ${level(int(1))}")
            line("KeyMint/Keymaster version: ${int(2) ?: "unknown"}")
            line("KeyMint/Keymaster security level: ${level(int(3))}")
            line("Challenge matches: ${actual?.contentEquals(challenge) == true}")
            val hw = tagged(7)
            if (hw != null) {
                val auth = ASN1Sequence.getInstance(hw, true)
                val rootTag = (0 until auth.size()).mapNotNull { i ->
                    auth.getObjectAt(i).toASN1Primitive() as? ASN1TaggedObject
                }.firstOrNull { it.tagNo == 704 }
                if (rootTag != null) {
                    val root = ASN1Sequence.getInstance(rootTag, true)
                    if (root.size() >= 3) {
                        val locked = ASN1Boolean.getInstance(root.getObjectAt(1)).isTrue
                        val boot = ASN1Enumerated.getInstance(root.getObjectAt(2)).value.toInt()
                        line("Device locked (attested): $locked")
                        line("Verified boot state: " + when (boot) {
                            0 -> "Verified"; 1 -> "SelfSigned"; 2 -> "Unverified"
                            3 -> "Failed"; else -> "Unknown"
                        })
                    }
                } else line("RootOfTrust: not present in hardwareEnforced list")
            }
        } catch (e: Exception) {
            line("Attestation extension parsing failed: ${e.javaClass.simpleName}: ${e.message}")
        }
    }

    private fun sha256(bytes: ByteArray): String =
        java.security.MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString(":") { "%02X".format(it) }

    private fun exportReport() {
        if (report.isBlank()) return
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "text/plain"
            putExtra(Intent.EXTRA_TITLE, "oneplus_attestation_report.txt")
        }
        startActivityForResult(intent, 42)
    }

    @Deprecated("Deprecated in Android API")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 42 && resultCode == RESULT_OK) {
            data?.data?.let { uri ->
                contentResolver.openOutputStream(uri)?.use {
                    it.write(report.toByteArray(StandardCharsets.UTF_8))
                }
            }
        }
    }
}
