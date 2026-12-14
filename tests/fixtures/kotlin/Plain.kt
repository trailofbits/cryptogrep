// No line here names a library symbol: a project class called Cipher, a
// method of a value of unknown type, a library class named without an
// import, and a class outside the catalogs.
package example

import kotlin.random.Random

class Cipher {
    companion object {
        fun getInstance(name: String) = Cipher()
    }
}

fun run(factory: Any): ByteArray {
    val c = Cipher.getInstance("AES")
    val md = (factory as Factory).getInstance("MD5")
    val digest: MessageDigest? = null
    val out = ByteArray(16)
    Random.nextBytes(out)
    return out
}
