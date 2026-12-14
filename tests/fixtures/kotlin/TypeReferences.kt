import java.security.Key
import java.security.SecureRandom
import javax.crypto.BadPaddingException
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.SecretKey

abstract class TypeReferences : SecureRandom(), SecretKey {  // expect:  | RNG |  |,  | RNG |  |,  | secret key |  |
    private lateinit var field: Cipher  // expect:  |  |  |
    private val byName: Map<String, Cipher> = emptyMap()  // expect:  |  |  |
    private val keys: List<Key> = emptyList()  // expect:  | key |  |

    fun <T : Key> method(parameter: Mac, o: Any): Cipher? {  // expect:  | key |  |,  | MAC |  |,  |  |  |
        val local = o as Cipher  // expect:  |  |  |
        if (o is Mac) {  // expect:  | MAC |  |
            return null
        }
        when (o) {
            is Cipher -> {}  // expect:  |  |  |
            else -> {}
        }
        val literal = Cipher::class.java  // expect:  |  |  |
        return try {
            null
        } catch (e: BadPaddingException) {
            null
        }
    }

    fun Cipher.extension(): Mac? = null  // expect:  |  |  |,  | MAC |  |

    data class Pair(val first: Cipher, val second: Mac)  // expect:  |  |  |,  | MAC |  |
}

typealias Encryption = Cipher  // expect:  |  |  |

val mapper: (Cipher) -> Mac? = { null }  // expect:  |  |  |,  | MAC |  |
