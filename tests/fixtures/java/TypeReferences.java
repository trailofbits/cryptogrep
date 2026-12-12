import java.security.Key;
import java.security.SecureRandom;
import java.util.List;
import java.util.Map;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;

class TypeReferences extends SecureRandom implements SecretKey {  // expect:  | RNG |  |,  | secret key |  |
    private Cipher field;  // expect:  | AEAD or block cipher or key wrap or public-key encryption or stream cipher |  |
    private Map<String, Cipher> byName;  // expect:  | AEAD or block cipher or key wrap or public-key encryption or stream cipher |  |
    private List<? extends Key> keys;  // expect:  | key |  |
    private Cipher[] array;  // expect:  | AEAD or block cipher or key wrap or public-key encryption or stream cipher |  |

    <T extends Key> Cipher method(Mac parameter, Object o) throws BadPaddingException {  // expect:  | key |  |,  | AEAD or block cipher or key wrap or public-key encryption or stream cipher |  |,  | MAC |  |
        Cipher local = (Cipher) o;  // expect:  | AEAD or block cipher or key wrap or public-key encryption or stream cipher |  |,  | AEAD or block cipher or key wrap or public-key encryption or stream cipher |  |
        if (o instanceof Mac m) {  // expect:  | MAC |  |
            return null;
        }
        switch (o) {
            case Cipher c -> {}  // expect:  | AEAD or block cipher or key wrap or public-key encryption or stream cipher |  |
            default -> {}
        }
        Object literal = Cipher.class;  // expect:  | AEAD or block cipher or key wrap or public-key encryption or stream cipher |  |
        try {
            return null;
        } catch (BadPaddingException e) {
            return null;
        }
    }

    record Pair(Cipher first, Mac second) {}  // expect:  | AEAD or block cipher or key wrap or public-key encryption or stream cipher |  |,  | MAC |  |
}
