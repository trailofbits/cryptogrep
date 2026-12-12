import java.security.Key;
import java.security.SecureRandom;
import java.util.List;
import java.util.Map;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;

class TypeReferences extends SecureRandom implements SecretKey {  // expect:  | RNG |  |,  | secret key |  |
    private Cipher field;  // expect:  | |  |
    private Map<String, Cipher> byName;  // expect:  | |  |
    private List<? extends Key> keys;  // expect:  | key |  |
    private Cipher[] array;  // expect:  | |  |

    <T extends Key> Cipher method(Mac parameter, Object o) throws BadPaddingException {  // expect:  | key |  |,  | |  |,  | MAC |  |
        Cipher local = (Cipher) o;  // expect:  | |  |,  | |  |
        if (o instanceof Mac m) {  // expect:  | MAC |  |
            return null;
        }
        switch (o) {
            case Cipher c -> {}  // expect:  | |  |
            default -> {}
        }
        Object literal = Cipher.class;  // expect:  | |  |
        try {
            return null;
        } catch (BadPaddingException e) {
            return null;
        }
    }

    record Pair(Cipher first, Mac second) {}  // expect:  | |  |,  | MAC |  |
}
