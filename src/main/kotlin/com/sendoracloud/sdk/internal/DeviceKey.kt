package com.sendoracloud.sdk.internal

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.UUID

// ADR-039 (4.34.0) — the device key a session is bound to.
//
// A refresh token is a string: a copy is as good as the original. A bound session adds something the holder cannot
// copy — a P-256 key in the Android Keystore (StrongBox where the phone has one) that never leaves the hardware. The
// SDK signs a short proof with it on every refresh (`DeviceProofs`); the server keeps only the key's thumbprint.
//
// What is stored is NOT the key: for a Keystore key `handle` is its alias, usable only inside this app on this device.
// Keystore entries are never part of a backup. The software provider exists for the JVM suites and the live run only.

/** One device key, as stored. [kind] `ks` = Android Keystore alias; `soft` = a PKCS#8 key (tests only). */
internal data class DeviceKeyMaterial(val kind: String, val handle: String)

/** The seam between the proof builder and the platform's key store. Every call may fail: `null` = "not now". */
internal interface DeviceKeyProvider {
    /** A new, non-exportable P-256 signing key. `null` = could not be made; the session is then simply not bound. */
    fun create(): DeviceKeyMaterial?
    /** The public point as the two 32-byte coordinates a JWK carries. */
    fun publicCoordinates(key: DeviceKeyMaterial): Pair<ByteArray, ByteArray>?
    /** ES256 over [message] as raw `r ‖ s` (64 bytes) — the form a JWS carries. Never DER. */
    fun sign(key: DeviceKeyMaterial, message: ByteArray): ByteArray?
    /** Remove the key from the platform store (a Keystore entry outlives the record that names it otherwise). */
    fun delete(key: DeviceKeyMaterial)
}

/** Production: Android Keystore, StrongBox when the phone has one. No software fallback — no key means unbound. */
internal class AndroidKeystoreKeys : DeviceKeyProvider {
    private fun keyStore(): KeyStore = KeyStore.getInstance(STORE).apply { load(null) }

    override fun create(): DeviceKeyMaterial? {
        val alias = "sendora_pop_" + UUID.randomUUID().toString().replace("-", "")
        fun generate(strongBox: Boolean) {
            val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                // A refresh runs in the background, with the screen off: never ask for the user.
                .setUserAuthenticationRequired(false)
                .apply { if (strongBox && Build.VERSION.SDK_INT >= 28) setIsStrongBoxBacked(true) }
                .build()
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, STORE).apply { initialize(spec) }.generateKeyPair()
        }
        val made = runCatching { generate(strongBox = true) }.isSuccess ||
            runCatching { generate(strongBox = false) }.isSuccess
        return if (made) DeviceKeyMaterial("ks", alias) else null
    }

    override fun publicCoordinates(key: DeviceKeyMaterial): Pair<ByteArray, ByteArray>? = runCatching {
        require(key.kind == "ks")
        coordinates(keyStore().getCertificate(key.handle).publicKey as ECPublicKey)
    }.getOrNull()

    override fun sign(key: DeviceKeyMaterial, message: ByteArray): ByteArray? = runCatching {
        require(key.kind == "ks")
        val private = keyStore().getKey(key.handle, null) as PrivateKey
        val der = Signature.getInstance("SHA256withECDSA").run { initSign(private); update(message); sign() }
        derToRaw(der)
    }.getOrNull()

    override fun delete(key: DeviceKeyMaterial) {
        if (key.kind == "ks") runCatching { keyStore().deleteEntry(key.handle) }
    }

    private companion object { const val STORE = "AndroidKeyStore" }
}

/**
 * Software P-256 — what the JVM suites and the live run use (the JVM has no Android Keystore). [handle] =
 * `base64(PKCS#8 private) "." base64(X.509 public)`.
 */
internal class SoftwareDeviceKeys : DeviceKeyProvider {
    override fun create(): DeviceKeyMaterial? = runCatching {
        val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val enc = Base64.getEncoder()
        DeviceKeyMaterial("soft", enc.encodeToString(pair.private.encoded) + "." + enc.encodeToString(pair.public.encoded))
    }.getOrNull()

    override fun publicCoordinates(key: DeviceKeyMaterial): Pair<ByteArray, ByteArray>? = runCatching {
        require(key.kind == "soft")
        val spec = X509EncodedKeySpec(Base64.getDecoder().decode(key.handle.substringAfter(".")))
        coordinates(KeyFactory.getInstance("EC").generatePublic(spec) as ECPublicKey)
    }.getOrNull()

    override fun sign(key: DeviceKeyMaterial, message: ByteArray): ByteArray? = runCatching {
        require(key.kind == "soft")
        val spec = PKCS8EncodedKeySpec(Base64.getDecoder().decode(key.handle.substringBefore(".")))
        val private = KeyFactory.getInstance("EC").generatePrivate(spec)
        derToRaw(Signature.getInstance("SHA256withECDSA").run { initSign(private); update(message); sign() })
    }.getOrNull()

    override fun delete(key: DeviceKeyMaterial) {}
}

/** The two 32-byte big-endian coordinates of a P-256 public key. */
internal fun coordinates(key: ECPublicKey): Pair<ByteArray, ByteArray> =
    fixed32(key.w.affineX) to fixed32(key.w.affineY)

private fun fixed32(n: BigInteger): ByteArray {
    val raw = n.toByteArray()
    return when {
        raw.size == 32 -> raw
        raw.size > 32 -> raw.copyOfRange(raw.size - 32, raw.size) // drop the sign byte
        else -> ByteArray(32 - raw.size) + raw
    }
}

/**
 * DER `SEQUENCE { INTEGER r, INTEGER s }` → raw `r ‖ s` (64 bytes). Both the Keystore and the JVM sign in DER; a JWS
 * carries the raw form. Handing a JWS the DER form is the classic silent failure.
 */
internal fun derToRaw(der: ByteArray): ByteArray {
    var i = 0
    require(der[i++].toInt() == 0x30)
    var len = der[i++].toInt() and 0xff
    if (len and 0x80 != 0) i += len and 0x7f
    fun int(): ByteArray {
        require(der[i++].toInt() == 0x02)
        len = der[i++].toInt() and 0xff
        val v = der.copyOfRange(i, i + len)
        i += len
        return fixed32(BigInteger(1, v))
    }
    return int() + int()
}
