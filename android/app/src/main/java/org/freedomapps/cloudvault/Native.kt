package org.freedomapps.cloudvault

/** The Vault core (Rust), the same code as the desktop program. */
object Native {
    init { System.loadLibrary("vault_android") }

    external fun version(): String
    external fun lastError(): String
    /** Passwords as UTF-8 bytes; the caller wipes them afterwards. */
    external fun open(dir: String, p1: ByteArray, p2: ByteArray, p3: ByteArray, create: Boolean): Boolean
    external fun lock()
    external fun dossiers(): String
    external fun thumbnail(id: String): ByteArray?
    external fun contents(token: String): String
    external fun extract(token: String, entry: String, max: Long): ByteArray?
    external fun extractTo(token: String, entry: String, dest: String): Boolean
    external fun restore(tokensJson: String, dest: String): String
    external fun encrypt(src: String, mode: Int): String
}
