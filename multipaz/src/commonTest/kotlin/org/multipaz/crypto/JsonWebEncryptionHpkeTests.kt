package org.multipaz.crypto

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import org.multipaz.securearea.KeyLockedException
import org.multipaz.securearea.software.SoftwareCreateKeySettings
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.testUtilSetupCryptoProvider
import org.multipaz.util.toBase64Url
import org.multipaz.util.toHex
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class JsonWebEncryptionHpkeTests {
    @BeforeTest
    fun setup() = testUtilSetupCryptoProvider()

    private data class AppendixAVector(
        val alg: Algorithm,
        val jwkJson: String,
        val flattenedJson: String,
        val compact: String,
    )

    // Official plaintext and AAD from draft-ietf-jose-hpke-encrypt-22 Appendix A
    // (https://github.com/ietf-wg-jose/draft-ietf-jose-hpke-encrypt/blob/main/scripts/jwe.js)
    private val expectedAppendixAPlaintext =
        "You can trust us to stick with you through thick and thin-to the bitter end. " +
            "And you can trust us to keep any secret of yours-closer than you keep it yourself. " +
            "But you cannot trust us to let you face trouble alone, and go off without a word. " +
            "We are your friends, Frodo."
    private val expectedAppendixAAad = "The Fellowship of the Ring".encodeToByteString()

    private val appendixAVectors: List<AppendixAVector> = listOf(
        // A.1 HPKE-0
        AppendixAVector(
            alg = Algorithm.HPKE_0,
            jwkJson = """
                {
                  "kty": "EC",
                  "crv": "P-256",
                  "x": "qy-BxXhaelX9Fqe8muRTu8HhseHYgMMGxyfAnIy0MC0",
                  "y": "ctfHN7Y4pkj7vZI-sgJ6BqsYwG-PDnB8j7TsfzHHJOI",
                  "d": "aAKxBMAkNm2AZDGv7LN5yodDwahJ5rKbrgiiz3dUIH4",
                  "alg": "HPKE-0",
                  "use": "enc",
                  "kid": "KfvD-eYaynUKba0ow-v9uoEV-twV6mYDyiAOWO6LoPM"
                }
            """.trimIndent(),
            flattenedJson = """
                {
                  "protected": "eyJhbGciOiJIUEtFLTAiLCJraWQiOiJLZnZELWVZYXluVUtiYTBvdy12OXVvRVYtdHdWNm1ZRHlpQU9XTzZMb1BNIn0",
                  "aad": "VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc",
                  "encrypted_key": "BNC1LPfAH7I5Fxi7X7lrQLFkdpZcSGoXpBw4FYvCY1wZqAX53caa-lyNLPHkzwQMAMFHoOoN_TRGSzb2Gw4aDlA",
                  "ciphertext": "I0sH6mQa6r-mgLHqI23-wzBmsTULQoNtANiHF_incW5y5BIB7qo0XN3NoOqf1IvH1UEfE1_Tu9Baf6M3z_E9eJK1oDV1Q8A6VnZUnhj0cf2UNQhufoVJOlpbPolLiecxwitIqYKPKfzJmG1uZ7lA0xUAiNPkUR9OSHpLYr9HWAa1DWDbczWOMtFnxCJwd-PfyjX5-5-X6kAcdj5z-Kx4losmN2k7r2T1BUnHNnZlSgcz5nSZBxvKqkXX3xl0Tw9ys--37IJD7UcIFfST6b0PXHzuKSw-attSD_67SRcpcxUTm3nyvtroYF8sg0ztQLuNkC-gwe7-uxPNO2iBDIypgImhvlTaAEcuHJDtFgU5geIXFMAlMDAg7cSk4ssR"
                }
            """.trimIndent(),
            compact = "eyJhbGciOiJIUEtFLTAiLCJraWQiOiJLZnZELWVZYXluVUtiYTBvdy12OXVvRVYtdHdWNm1ZRHlpQU9XTzZMb1BNIn0." +
                "BKqUaiyoPbH1jnjApcpjGqswg7npGSSXFcFv1nGaL6YYs3S27c8Yi5V5rsds91bV_UjdqzLlj2zuuAPWetLMab8.." +
                "fO8VQt1DsdgtijGci90sO8sNvws6im8Yko4NnMWXVAM5GaHbHYRSGnjs6M7GnkcaTrEjy8cxDDLZFKTwMdYGOjYBsbTVVAoIIm" +
                "Vd8tXZNjQswaPU8t8OP1jCwo6iw8t4-Hm6hCE61uzhEd_r9XkN4blHjrcAoCICcwqn_5lgJCTPQezJtiTAhrtHpC1quPA3aO2P" +
                "yhui5CzOtk967IC8v28jq6K7C3mbu-m10bo0aWqdybibCiiS5A89PXFWurW83HNnJFdoiqZRTtF4d_OAQ2Jq9FCrahrh43Xqp1" +
                "z3HYjf73_rOHYWXzv8jGorDAKjsPgxYN_9TgGUstjiRIMLj9dJXxqrPkRLQ4VSAzVWCNe5MabAR1sFFB5tx_gA.",
        ),
        // A.2 HPKE-0-KE
        AppendixAVector(
            alg = Algorithm.HPKE_0_KE,
            jwkJson = """
                {
                  "kty": "EC",
                  "crv": "P-256",
                  "x": "erH26InyPQifTIwmyKs63u4SUzglAHXNm2ZWT2LQ-rM",
                  "y": "GTGOC0_TnYc_Cm4dsgY8qdixil7AObs5-Xtk0QJeoH8",
                  "d": "MzJOwOcw1LDGZ-Ia6Zz5ay9zWUZKIhXkBcfq0dPA5Do",
                  "alg": "HPKE-0-KE",
                  "use": "enc",
                  "kid": "23i_7tQXiLxih47kQtE2yHy7d8q253Kp9R9i6aDyHng"
                }
            """.trimIndent(),
            flattenedJson = """
                {
                  "protected": "eyJhbGciOiJIUEtFLTAtS0UiLCJraWQiOiIyM2lfN3RRWGlMeGloNDdrUXRFMnlIeTdkOHEyNTNLcDlSOWk2YUR5SG5nIiwiZW5jIjoiQTEyOEdDTSIsImVrIjoiQkNlSmd0RGZGeVdtTDlJek0yT1Vnd1owWm9tWHVhb3BEcW5fR0JYX2V4N0pENlRyWWpLOUI5R2ZRYWhIamRuTGlsQ2V6WlNSX2NvaUtnVC1IQVhnSlFNIn0",
                  "aad": "VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc",
                  "iv": "hsc8LLwbgwf33MdT",
                  "ciphertext": "vwkACubXsG6xfuEbeZW24DJWq-ZlRExN1uaTyfwaNoCwDaURkrC0Vkc5w9B_KntgOMYvOgAVfSkqkztcRFX-AKIaOKGKYvPAY9ujuQtyA7SFMvaOjmao2XD96LtoeexaYrganCxHvJhjgyRH8xpb_QYVUGdmpjj9r_uNqZVTAuuUlrE87LbGkNaQuHpRCpYG7JbYHp8Sovnbepy84ORGXkhg7KamMfQQQ_ob5C5aY0g2BBqRgyuNErzDCq3RVVo91ddpGbSys25jlvAbqziBW1YOLIoLoGJDdqbykKzjravg1R1g7QCOpdN0ozcE_oEEHFEyRTilYRkxH_CqV2hxhakqDpGj3Q9qHGigJEk",
                  "tag": "Afab-bCOAfBSYJgIsaxxZQ",
                  "encrypted_key": "-mXiAU7aot-kdZ8KhWDoM_jXHk6_B5g0vH77u6r49os"
                }
            """.trimIndent(),
            compact = "eyJhbGciOiJIUEtFLTAtS0UiLCJraWQiOiIyM2lfN3RRWGlMeGloNDdrUXRFMnlIeTdkOHEyNTNLcDlSOWk2YUR5SG5nIi" +
                "wiZW5jIjoiQTEyOEdDTSIsImVrIjoiQk4xRWI1bVFCZTgyLVRpWTJYc0xjWEhmb3ZjNWFxajRIRW5Ick10aFFoMDhqUDl5Vjd2" +
                "U3VBZjZuYjNLQ3pSUWJmbHlGV2k3bDlrR3BtTm1xaTNYaW1RIn0.lnz6tY7OMgEqr2dUBFLhbRV5SV5NnnE75YoGf8fdCdQ." +
                "B01l-CsTkWGSh-8o.n33IRmokhNrqtaG5AL9COw-bVmYiPqCLBgludwQF3hyMYuagt4xxbKA2YdLHzgYk4ZCZQRdK5UJJcIKUs" +
                "BsWNyDYhS0oZVcxq3wXOeG6jkEqUCzTU3PS0JeLW8uihm9gSjlW42dKUiYjqXL8kIJuWbCxqYs-Dslm5hfx4u_a06hvIRvJjVV" +
                "Q4eWZMtUo5nIumyyid9qKwFFo_BLXaSxRZ7sa4TSRpu1Qywl8t3HcnnKThFfCSc6jIcJ3O9GIFXMDKqzBiciaxjim3xfv6A3qM" +
                "HmIkF_rTT0dj9qmlolOfZeElX7sseq0EpOe9MPwcpFR3mZVUCe74FGUJNj4szJTb8pVgaZ9Yo5rXFKKn9s.MCd0fKMDwsgD6MW2" +
                "XKzWWg",
        ),
        // A.3 HPKE-1
        AppendixAVector(
            alg = Algorithm.HPKE_1,
            jwkJson = """
                {
                  "kty": "EC",
                  "crv": "P-384",
                  "x": "CTphb4EF35SSZgrk9rYHXkdalQLTGRApFRiAF8eVteQtOIZRbZKV0iEv9eiSElLT",
                  "y": "6KddFD8aAVzoJNq1Jr_4oZ3t7SGZm3qgXMHN7sB_KAlxTydxRaVXArFKQyyffOj6",
                  "d": "UzFpz5G-_kWkiCKWCWdRXFxVoz9fTY4u9I_XmfPoOI7eEf0glEARLbsx06wb1EYu",
                  "alg": "HPKE-1",
                  "use": "enc",
                  "kid": "K4P-SJHnqUpz-qTXlYCBV6ITFu8sH_gsx2KGMEcjk9s"
                }
            """.trimIndent(),
            flattenedJson = """
                {
                  "protected": "eyJhbGciOiJIUEtFLTEiLCJraWQiOiJLNFAtU0pIbnFVcHotcVRYbFlDQlY2SVRGdThzSF9nc3gyS0dNRWNqazlzIn0",
                  "aad": "VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc",
                  "encrypted_key": "BFX1YGr3AR4szfTMVMWctHh2LGBPFdGdJCfft3QYR0mL-zCeJgZkcYzFlD1EID8dFfDv_YNU8DRmm3qzQ8oMsW4ZA3Qs_iQpaEVj3AOsNWFD-yLq1dt1fF4r6VAufu0unw",
                  "ciphertext": "_AB6I_8GkA-U9Il2XFNJ3kBDAJ9P1erWUzWzBFgRFM1NhlkE6phABLmhTNc517Vk-YJ0P_7WQqbUnMwgRBQYDycPdhh11ZGvRYI6EjbHXRD8ctVDX_WaWE6RPfY3GxA1Rplh5ZcKYus2Pln1nOseFvC9NEZkuLNLyM8jBVgwq_EQtH1GQlSZwK8I1TyBOcBtWcXnYqy-XK8Rbj3eifbQESKZPedVqMXcQ03u4xdikZp5aqLJCLmwN16pYTgSzXDW0d0IHPc1tqLF4eUFrFfPokckpe92pP5q1DMetRLP7G46oPLXMBQ8tFd_FxtdVF1mrqV3l2KB-JC6unu9ZWwEBt6s-p1xZ2jjIiqTC0Hy-0pK8YmfOEKj5SKk_re1"
                }
            """.trimIndent(),
            compact = "eyJhbGciOiJIUEtFLTEiLCJraWQiOiJLNFAtU0pIbnFVcHotcVRYbFlDQlY2SVRGdThzSF9nc3gyS0dNRWNqazlzIn0." +
                "BG5NsNBMLw2aHZgcyEGwC2D5L3NQqWp6TCVneiNrWzK9OCuIqpZ6mxkTxf-UXtO2BiQjFLSm2GCnPItrjFEjHzTvg_aPUjZVNs" +
                "SWFhgHseLC40zvBvBqhqGyRT1btnzhYw..k283DSyVnTKkfQnB0ngaY03st55x1OBqHLvnvp7VM0jA-yxgC7QgdAiyDCxfnpBg" +
                "LE680KyJPJcDo0F9K50O2wZOBC5VAPUZlvkOkGucTvEfnVn6HPd1c-Btpm4eMEHOzEZ69nMQptgOtaA_XTdhiA34CX_bMaPO0M" +
                "wrXu76HrMlfSXZ1C-298ZPHDOBHUx4IJROJaXMh4NKq76VLkIsdAdgguT4SXaTYBka5c1vEcLtjQh5zKtQHXHHevHO6gZmneYs" +
                "g6sx-PvrXPItQe33bGwYAJ5zxhKTynoOfDa_zfZFSdWz3OX1wMa8WZMbCU1ibIjiEv0H1pOO0cs8mt7Xs5xjTqKBlW6m8EecD2" +
                "H9YBqB4DVbMsckNnxkqIEM.",
        ),
        // A.4 HPKE-1-KE
        AppendixAVector(
            alg = Algorithm.HPKE_1_KE,
            jwkJson = """
                {
                  "kty": "EC",
                  "crv": "P-384",
                  "x": "D7VTLUkObllwTg8aYvZPdcnNINDy25kvNre97TKptpQSB6-IjvHLCWQJHzlDiGYA",
                  "y": "njG34YWeObrJ8AUOH4lvqspRcCViqbkn2vUPbcTUUSOub44OkVrFqwznzkdIEKrT",
                  "d": "DJll4Ommwo21BHxww16GgoGaxXWPKFY6r_ppQ7wRempir7VQ4zr0r8_iqqHf9hUp",
                  "alg": "HPKE-1-KE",
                  "use": "enc",
                  "kid": "dCxtIy9H8XajATicOvCTQMh4ZPgz6YsOK5ssKHeWWEs"
                }
            """.trimIndent(),
            flattenedJson = """
                {
                  "protected": "eyJhbGciOiJIUEtFLTEtS0UiLCJraWQiOiJkQ3h0SXk5SDhYYWpBVGljT3ZDVFFNaDRaUGd6NllzT0s1c3NLSGVXV0VzIiwiZW5jIjoiQTI1NkdDTSIsImVrIjoiQk10NGNmbG4xbk02SU5uUFF1cVRvUEpWamdySlQ1SVNlS3ZRdE5VX0FHUnR1YWJTeGFhYndjTi13S3pfQU1OUXYxM1VZa0xvSDhxTGlVMHJSeG4ySWoxQVFCUDBXSUY4b0Zsc3g1YUhWLXY4WWp2bDVzTkg5UnFuNFpiOWplTmNaUSJ9",
                  "aad": "VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc",
                  "iv": "Wi1O4jqJpo9trvrT",
                  "ciphertext": "GVGKeyg8z5mBfpS-02_JtaGiif95jyOWTHY6VgNgIgj38noe_LceUOkpsHVrTj_3EBRE_d7U8zsOuSLUVj9PQd-rXy2m8rdUsCkOS9-_0ik4tgH_o2d1wfLH8MTjzYHpcFeIVCX_1w3yRa2fhN7Rg_98A2Pd_sTH0A2CPtMhvETG-8JRQwlLZTkFWl6jpEQ6qH07NHBpy1QXLsWdHSXIY3Bnusu9EpORV2W40Z8N2RWmtT4rej3Ccg7JCr-9pBNlKdA6gX_YTRxCFWop1v_567S-qkTcm2eqpGs67S_97BauEzVUMiKqa0sMaz1BwbNoA14Ey3orPEL0suJYxTAbj8jEo3EDbL_bz0dIsVw",
                  "tag": "127mPyxGskfRdYmBmbGm9w",
                  "encrypted_key": "-3WGOxsdBssqlYpsWKmSs4rKWbqh4_guvdNyelGiCoSkSNzC4lRnGxvPOy835mfJ"
                }
            """.trimIndent(),
            compact = "eyJhbGciOiJIUEtFLTEtS0UiLCJraWQiOiJkQ3h0SXk5SDhYYWpBVGljT3ZDVFFNaDRaUGd6NllzT0s1c3NLSGVXV0VzIi" +
                "wiZW5jIjoiQTI1NkdDTSIsImVrIjoiQkxyVFI4SEpkcUY4eklnc2h5TmtvaVcyTHplbjdoa2VialhfRDhNMWVtaWg0Y3JlWFVE" +
                "UnVtRFVRWFlCZjN5QXdOVWRaNHoyNUExaF9Bd3hPVTNGUWE3S09UT2ZPNUlYVkItT21IcFNVaEpQcHBHSXFyTjJkOWxWNWZpS0" +
                "djUkVjZyJ9.biPJlwnk1MoJKdzAXLS9go5jflQ68qihUJqreC4hALwF9nXjghFzKY6yj4hyUtRa.schW4QaSX0SNVOqD.5rtsa" +
                "BNI2luA7gSzaHub-dSBOOlJkT7FbwtEoJRx8PMiSqtWIDlv21yvUjalft6EYxfQHSjmi0yPVjhjmpCj26Qga2gkoDLxAgOB4tz" +
                "pIsk-gSgHY3YpgZLkSyxx-ZhtaAdXphQAzPmaeDjM8_DRnvSzyH-Hwg9HHs7jmIzqJVsoBULQop0Lk7brPXiiB5s08F2Ib6rde" +
                "rcbgDTTZdVXcyiNQhKoGBUOjy50FxW4GkuyTW2MH0_0VecBSrAWVg248pJSnPwvVcdCocPTYmFiSw6M9MSwl3A8KKlU33qUYap" +
                "B75qOUY2zQmh8IYFFUiyMwLX50EKws1YSmNGHYbp4iDCQ1ZAqTCwY7oM2JGM.PhKLqKcrR4CexYEDXRlEoA",
        ),
        // A.5 HPKE-2
        AppendixAVector(
            alg = Algorithm.HPKE_2,
            jwkJson = """
                {
                  "kty": "EC",
                  "crv": "P-521",
                  "x": "ACDaefJAD-xbCAk4C5QadlEtEinEV9JRqyz7MHzSjK-8V2zn0dvNYRtdQYfyddZ1LiN9dzTxuyEaqlJ44-NzoJQc",
                  "y": "AF9ye0Rd9NTTGSTlkBUcpzXttxHOaTfQi5E6QNublPXTyuRX-X54EDzdy1tnsBECHNmTAx7rNiR42_Y6ZbKauCTE",
                  "d": "APRq4c1AiF5IoYKHKz7TaFknSvSxn-gH5ZurH386OD1dO6I2tcbHlfPPoFUO8miVUihJuHIpcxDFGIRwe6kgPZ-V",
                  "alg": "HPKE-2",
                  "use": "enc",
                  "kid": "MDVVyxq8x1VX7I1X3oVf3nJY51r55uNlZ9xHpC-7sS0"
                }
            """.trimIndent(),
            flattenedJson = """
                {
                  "protected": "eyJhbGciOiJIUEtFLTIiLCJraWQiOiJNRFZWeXhxOHgxVlg3STFYM29WZjNuSlk1MXI1NXVObFo5eEhwQy03c1MwIn0",
                  "aad": "VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc",
                  "encrypted_key": "BABLi4eakSyaQfL3PjQqiFyDexcKydTcQirDIQRFF2f9uh9eZUECuH6Ows0u8YFnjCkg3zJ3yR0IX96ZbvHxfEVwgwC231EE1fQQiaHHYCOLQ8eA7uv8lyLgSk6Z542ocdJUWWbxMMbnBwkEWKnCxYtynpohK_aSvTo1tVceSeZx9wGfOg",
                  "ciphertext": "u5D9fUTR78AJtFaJ0u64aF7t9cBTVcfdP6KCl2atfY8F6RfnejVqeq8kQOGdhwAijGihwWy8-hIVVK0HpT3VZdP1Wblf1FdHdbtgIt9m8Eb530sDFWmO7hdgz6P_yc134MyA_SXYDpMEP0SEN-q53flL3c-hYpNHVFp6cACAbzZ8Gqg4tomZAuxiuODgrj14P4gCuhgas8h_AyxDC0kPctSBime1Tcnekp7TnJjVUpcmyzzpSSUwmec1J526NCkbDFLiY1dr3Tq7UjZi6cnfsA00d2HPWCW8x6UjEY7aehKTKz06_IowoDzeryLGntpYwt9DeJp5ZXeaCd9eLlRDXo70Ow9Wy21flTWDv9h7CVUpNE-JP3ULAF7FGOiA"
                }
            """.trimIndent(),
            compact = "eyJhbGciOiJIUEtFLTIiLCJraWQiOiJNRFZWeXhxOHgxVlg3STFYM29WZjNuSlk1MXI1NXVObFo5eEhwQy03c1MwIn0." +
                "BAAwPUHl_bLWN0BFN3kjTKNBJ5CUlaRVs8MjYuQdjyjVi4RMZj19-5xAajscJ8zRJhAtkMMQaoI316TSY0KJVSynygAggzz5tz" +
                "7I9Y_zJVn_1eIMVKyWZ8Mo0zI7htZSxw0MOcmVfEgxPzSQWDNlsAVrfd06ygq0wOPrV4Rm6mDKEWZNzg..Vgu7cjxvVby8xIpo" +
                "nvp03Zk6sm4mBtu5xYR2fIC_R6WK86ReBTtipkfCOavcLcQKrCeVPtPjnRizaDPXD41IOzrCCWVfTDLV0Y9OdeDjzLuwBn_5Bj" +
                "9jO40XvnfPcRCUBINuN-YfUgG0mMBmIbmOCUATQHT6M_cRaY9F861Phu15hURAZCxv5QwY1XrvlWceziY1euzMjaQCaTxfa6ns" +
                "Vyr9zd-U8suti2dknVValb0XJRKiBph8pwJ3Zuc7SY1fGYTSIskDkw5NpojtHnzFayla3w0L3e2vy9EEnJ0UxgO5Sd9inFqXYw" +
                "V92ZqzrX7Dy4-LkY1JRx7bPMwkMZuCBegz0YcXpwzaJO29sr8Osecmn1UUFKkLNC6gqjPA.",
        ),
        // A.6 HPKE-2-KE
        AppendixAVector(
            alg = Algorithm.HPKE_2_KE,
            jwkJson = """
                {
                  "kty": "EC",
                  "crv": "P-521",
                  "x": "AKA9Ra4-VaZVMoXlIbU2DNQSiKe92-zXuGI73CtGpibQbmyTpuLV4TN3UWcGHpO8krMaStuxuJOToVLqVUWm0zmF",
                  "y": "Ac-o4fIpIKZqPQKtEi7f04_vXnW-3BH2K14WSUp_tWsgSuHai8CGuWcwGkB5iKNpwOvh77Br0Vk69orojXETMy7W",
                  "d": "AdeDTmkW31gpYbnoI9V297i0tA28dNYR1VS2lRyn04x9UQItmnUG7fp2Wc9CQgGd1XCWYjtJsl9IQx8q0ylTKD2T",
                  "alg": "HPKE-2-KE",
                  "use": "enc",
                  "kid": "hsRjjUtVSsbXZr5gfmhzqZ-RSs-K_ofzOV09sHt6x8w"
                }
            """.trimIndent(),
            flattenedJson = """
                {
                  "protected": "eyJhbGciOiJIUEtFLTItS0UiLCJraWQiOiJoc1JqalV0VlNzYlhacjVnZm1oenFaLVJTcy1LX29mek9WMDlzSHQ2eDh3IiwiZW5jIjoiQTI1NkdDTSIsImVrIjoiQkFIbWg0VmVCVEpqTEIwVTJNSG00RG1KMFRGWXFjSC1fRE9xMFExRDRhYVJpajBfOFR5U2VwMG9TWGNwREtNWVFNejNSN3hFRmVOMmJTcWNoN0U5SThEenR3QkxwWW1ycmFBSzFNdTdORWhtQmZrM3paYXpmZFlaa2d4ZVVEcV8xOGJLVDRZWjBxZmVpQUNMUzJ4SlJfdUIxT3l0eTU0dmdLS3ZpSi1uRXdaSFNDcDNFUSJ9",
                  "aad": "VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc",
                  "iv": "SYlEtaEkTYevJFBW",
                  "ciphertext": "ZXzPE7tkBWov5kjsQ47b92iXu_t46Et7ndoEe7ZWB6xKz15sC8GL0XKCYJRTueJLMwJsd9jHzcyFrqMp8sDSJMlFSZfvlnzLJube8bEByDbIMUvCp7BfyknjwPzkdthDwvU4iaT6ajpgzJ3XeZA44zoEPp8plP7ZSQR8fnuhew1R7XBnpY-dLOD5DyvPA7D3LRxejD73gooVPsyU_tR3lmpPclXq_KK00XiVnuDjN1w53RmgOPtQ7Tmb4x1xkNcu4e-wCjjF2cZ82WNLjXhLWFaAlToVrCkyHIy7j_uAWy8w1WyausE5pOGaUuVX2i2jSG6A-zMU4yUsgsv7CbFD866LvykzvmSXT-6MQ5I",
                  "tag": "3J67UwTJseHhB_oYfWamxA",
                  "encrypted_key": "VKWtVxVx6mS9pBXZzkD8Op8f0BFKXVEmd9svXFgXwkMycMXizR1zmQdO0_FozxPF"
                }
            """.trimIndent(),
            compact = "eyJhbGciOiJIUEtFLTItS0UiLCJraWQiOiJoc1JqalV0VlNzYlhacjVnZm1oenFaLVJTcy1LX29mek9WMDlzSHQ2eDh3Ii" +
                "wiZW5jIjoiQTI1NkdDTSIsImVrIjoiQkFFTUlGcWlGUHVFekhlb1RIVXFHenV0MWlVY0VsX0lUWGRjNlJKUEhfUWM4UzdQVkFf" +
                "cHROMUttLXVMZG9TWWxfRmNlMmdabXpwbjlTRWpiZVRVOXMxOGJ3Q1pxUUpWcXhidF9jVXk2RklFZGsxUEh6c0F4a1Rfa0NJNj" +
                "h5R3NJSVZWQ0JBYkROQWhEb1NBOWt3UGVMd29ESXlwUVgwWnBnbW9rVFhVUlVJM0NrVlJTUSJ9.np-f7Zgo1yJFO4h5HJkPi8E" +
                "YTsdGFCmnk16aTe4ft5EVXcZhu4HSGpWyNTjxbSKT.Pe4QDK53sKuyRFcy.brG_KUQoD1h52jWgbDb1zFzbMIfWbBcK-naIdYJ" +
                "tYW5iJ6qw8-a-9FcXL2x2sIRoMsj2KqylIqNCPE9OYr96GWlsYucz-tRHqcwGkoG6JaUIq3OMxr0MekOfWtII8epaldQw1SyNW" +
                "enaTc2jGjyoA9MJ78VV_O4uKORhTi4lP8bcv6X-d3utnIeUSgTUQQc4AWBUoSfymKHeo7gL9ACAwoGSI-mgIeDeI-7K5m18VjD" +
                "_5rLzTFEKVFhrMB_c7mSVd-_nv6bVtncrros3_5a4I5C5V0s17cTljDJOTiR2i4s3iPyVaki8544bIBU0_t6lHFQtotb5ZL8zU" +
                "P50iyNeYjbXSdwdn1Es3ain4SA.Os8mE9afh0oe6UgoNp6-yw",
        ),
        // A.7 HPKE-3
        AppendixAVector(
            alg = Algorithm.HPKE_3,
            jwkJson = """
                {
                  "kty": "OKP",
                  "crv": "X25519",
                  "x": "Pyv22rGl5uY-24SOA_wda7PO4bIw6bobrD1_5VgF3H4",
                  "d": "VtBu3AuB4_RKgDCDqj1j-_Kzf12ekvaGxoAGmMDcDks",
                  "alg": "HPKE-3",
                  "use": "enc",
                  "kid": "n9hjOrhXxsQ_lTMu3PqkjHgwJURHZPF3HY5p-LFEgyg"
                }
            """.trimIndent(),
            flattenedJson = """
                {
                  "protected": "eyJhbGciOiJIUEtFLTMiLCJraWQiOiJuOWhqT3JoWHhzUV9sVE11M1Bxa2pIZ3dKVVJIWlBGM0hZNXAtTEZFZ3lnIn0",
                  "aad": "VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc",
                  "encrypted_key": "Ch0FElgndJcJkvCLEWpRpYJo3gbwn-CzVke-s_XH5Qc",
                  "ciphertext": "9iGWYstawHANKOPNlkohsf0uSr5B1fSsTt5AYJzgI7WckZSyHooM2gEGrNf1b8TzPtWAnq7fGXgSTd76-Bg_DsDu-EsdEnb9XE9-7jaLLbP_pJ2JNK6R1k420ZvpTqlAPk0Zu1tW8ZREYDtbw0K8aM4gIY4P8vqFba2mJxv0OxEXTP5ur2pTOOcWhZ0E4ICUMDD1xcgzgziEsunxeFdU2X2okwVRr6pQP4XIe81bde7OY1qhaa84mxmMBNoOBgkE3vlV58KHR_JFKUkGlt_0FKBsrpt1yq9gZUzF2_8uqD1xHiMrw3zyLcKH0hdJvLfZv3s_0sYAk98tPF4uZVmkyF-FC0n83vghekRCLR_HJg_QZhfWsSAhETnydVyJ"
                }
            """.trimIndent(),
            compact = "eyJhbGciOiJIUEtFLTMiLCJraWQiOiJuOWhqT3JoWHhzUV9sVE11M1Bxa2pIZ3dKVVJIWlBGM0hZNXAtTEZFZ3lnIn0." +
                "UkLR0N2IgxHkSZMhcCfxVO_F12kcq32ccJ8x8M4MfBE..I8Obflj3vInszfr9sC1tnnhaGPSGAL9L1-mURYJqYWWxTlI0OZrFS" +
                "KiPY7dAuyrITxTiaboZTF2yNo0swzp8S5DTil1KdxCzrMUtz5Lb-rMbR5Q5uNO7NXegJceIQkR8p7iMfNXETCI8Pv36J45yDQD" +
                "HrjNc6ZuJ8Xn6pHNFFot67L1GI0ULsrS2TCqztg2p76A1nObMGvA-1w5zwU6NN7p9WPCrvIKwO6MIl-LR4MV0-jnlmd5dlw3wG" +
                "P5DDfqms7lZNbZ5X2d5U0s_7aT4Zar6ixUZrI6bSj4gntrEg8nLz9IlBT6tE6Gic3I2Abxbj1Ewn20WAZetzAQzWNdJk7lIZYAJ" +
                "ZLeeBip605kw5DuwSEK_3jlXnPsDO3Zs.",
        ),
        // A.8 HPKE-3-KE
        AppendixAVector(
            alg = Algorithm.HPKE_3_KE,
            jwkJson = """
                {
                  "kty": "OKP",
                  "crv": "X25519",
                  "x": "4XxzVQ5b1_2KId4eH7vCgtTMFS-xpFQdlewl7Ldgwmc",
                  "d": "nV8mMuP37Pu7zvd7i-Fqg8HLYpu2wWOZFb1FdkpV6iY",
                  "alg": "HPKE-3-KE",
                  "use": "enc",
                  "kid": "rZvhw8SPuKMGlrnzm-J4DZ-G4niXcJkKvb8tAbz4jJc"
                }
            """.trimIndent(),
            flattenedJson = """
                {
                  "protected": "eyJhbGciOiJIUEtFLTMtS0UiLCJraWQiOiJyWnZodzhTUHVLTUdscm56bS1KNERaLUc0bmlYY0prS3ZiOHRBYno0akpjIiwiZW5jIjoiQTEyOEdDTSIsImVrIjoiYmI2ZTlwaGtPSkstQ0hkaFR2WDFEVnd1MHNidXhoeUJTWXFGSXFSWXYwVSJ9",
                  "aad": "VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc",
                  "iv": "p1k2S0Msw_G9W3jh",
                  "ciphertext": "AAmFYE2Bd90ybLZfRKLnyaiCFFBICLQ2857GNggF6XHVwRu1BFBgG-kSsGNO_XU1F_KCJIjjmphNm7wjRcSon1yKrJfgOGPD7X1Ft3O83qyJ0HNHGE1lgwELwYVsbNQ3MnbsrQFXfctTPEPFCqMfkvuNcmxPdXyMUI9jw4vZcPgn7EMDYYwCnVV4AGJXR-wd6bpYPxoz86k_elWnHtobyGLzSJGvcl2MUvpTThrji_Oi3jel0SevyJpYrJxzzEbPAYAKURdPDxY6fEGuYPx-eTq12_a5T_buhvKsJnuzUTk1ll4K9Pv6n1b24Fj5oJ6J5sPzehBvDjuJbV2blEoQFAHxpPP34lS4GPqeUPU",
                  "tag": "EtvUOjRzhh3I03xF5A9TOQ",
                  "encrypted_key": "otTTPK-6HbSKlyuEjdAQVUQisPPIeePcDf9ASl1rzsI"
                }
            """.trimIndent(),
            compact = "eyJhbGciOiJIUEtFLTMtS0UiLCJraWQiOiJyWnZodzhTUHVLTUdscm56bS1KNERaLUc0bmlYY0prS3ZiOHRBYno0akpjIi" +
                "wiZW5jIjoiQTEyOEdDTSIsImVrIjoiWGJmaDE5cnBibHBDTHNjOGVqelhUSE9SY1hFa0IwUDJaNkhpcGpONV9VdyJ9.T5egCQZ" +
                "lUyP8UKtq8XrfHgIbEdNLwID1-nupqh_APHw.Q7ejfTauKt1TiYTW.6KHlyH3zHQlDPTrw3R1v8csmoLs59QY1B2NpWGhD1eoP" +
                "dHAriRdhz62FY3JbDDykg0u_LfWTs0cMj5xqhAXLYnWFBpWqNlGSAZAcE_S9EBAg02ymscpqhRygMhu_mPXpLwr8INYCA59utn" +
                "QN6d4yHcV3LgocTx4OV32wPtm9ztydPGVLA2VQhCDx_AytmkRbiv01WjH71WWvBeSElHBlGlNl-6t1sIv8VaTPUpCO3b_iaoLb" +
                "iRxhH_zTiLsVjJFiR_GeSo7qBnmvEYOvb_QncKGBi3RPwoOJBuI5cEJfVZo2oenqla61H6glWOazG6lwtgA0Yz4y0b7reLaYIS" +
                "Q_e9hRlohzGjSsHd6WLYw.l7VO2LxXTh-CTI1qDf6FeA",
        ),
        // A.9 HPKE-4
        AppendixAVector(
            alg = Algorithm.HPKE_4,
            jwkJson = """
                {
                  "kty": "OKP",
                  "crv": "X25519",
                  "x": "N5icT6hvBDpsc9a2t1mXfsDBGsvi4VNTNoINejK5nCY",
                  "d": "0EeYQgglJkckhiVP5aGzyrQHepapUd39QlbI53HnWOQ",
                  "alg": "HPKE-4",
                  "use": "enc",
                  "kid": "EMf0FmafX1CDECti7cvCWZddOvzvPf3_nmXI39eiO18"
                }
            """.trimIndent(),
            flattenedJson = """
                {
                  "protected": "eyJhbGciOiJIUEtFLTQiLCJraWQiOiJFTWYwRm1hZlgxQ0RFQ3RpN2N2Q1daZGRPdnp2UGYzX25tWEkzOWVpTzE4In0",
                  "aad": "VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc",
                  "encrypted_key": "WPuUGt62N-ZPXl0IMvwqVI5AuWnkn-ShiF3T5xF2KAQ",
                  "ciphertext": "dKwJ1poXJWUfVzLGr1UbCfJpZ8bx4tLlzFMwlcb-RN4do0umqfRc_J70pxgWt6MEpFxAFd8ZzDUzGtjZbt4k1c5vcCX8_XLT87JUYEAFLcPzgT6pdqgEjOJHd3E84HgphLSC-D117RVpHH-lkUp7NKg8hbJ67ZrDnPvT_JwpAw8898diWI-Gys3K6tSox0RLHFVldHTjJQWE28EPWWJ6ewklqd28rgTMc8zm2lpapa3p5hOSYxUB2IQ6CkU7U7SaPNrW3VspdVCbpjajOchTWIBokxihbxyIH3IT5xMhYjhcrkFRLbF1X_adZjTF1nQFXnBSynAnEs5q2RBExeNLYb6Dc9TDDzjV009xEqX7mpsrhJKlkw5-SlFIsaF4"
                }
            """.trimIndent(),
            compact = "eyJhbGciOiJIUEtFLTQiLCJraWQiOiJFTWYwRm1hZlgxQ0RFQ3RpN2N2Q1daZGRPdnp2UGYzX25tWEkzOWVpTzE4In0." +
                "Y2SoN-pcwe65RNXeomaV8hgkqY5sBn1t9VLp2Y9_1UU..qQJ1rsCOLV0Z2sFQh1MjkYP2Lmu2O_4g2JWWxWSJNqgvPVmXoEoW7" +
                "Ls7WNcW49aSYJiAmT_J_W3TfhP48qPpsAuaLP1MK4iA-hWF0LLfCAQM5wST86_eO2ewwSfXEwTsJoMeqw2A4lTifulJmNT8IXH" +
                "zhU7SmmLuRoni_MUpD5NzCy7_M4yb5v1wQ0CcbjiBJZn14Y9dufP0v6kFoR50ca95rIflu54TH_i-Z9CReJHZBmlcKcsuejfP7" +
                "HCpQx60VRCpFZ9IsSIQgGJu4QSMzQToDZW6vhnSQBzeqafxC4082Lrh3YlQ21CCJ6AjOEuStYvvtYd6Yem9GxG17Y_Q-b5yePF" +
                "rn2gHa0j7avoqKQqTjiuTGjruFejEBjnj.",
        ),
        // A.10 HPKE-5
        AppendixAVector(
            alg = Algorithm.HPKE_5,
            jwkJson = """
                {
                  "kty": "OKP",
                  "crv": "X448",
                  "x": "fjqBGwWuU4fodrTA1rAnN8x1WykKMo_MXoFDdssKrzo_FAj1v70mJx5dn6ZdJ896Tg0HcLSPjlE",
                  "d": "aw967bbjUbpRJLrL18RI0EfPRQGRHCVC1eUdM7sTODLvnPXYniZ0Sx0wMWi7gHLFH2GQPPc254g",
                  "alg": "HPKE-5",
                  "use": "enc",
                  "kid": "VlMlFEMhh4sRZdmn0SZIcar1R4xs_g1lj04VbypUALQ"
                }
            """.trimIndent(),
            flattenedJson = """
                {
                  "protected": "eyJhbGciOiJIUEtFLTUiLCJraWQiOiJWbE1sRkVNaGg0c1JaZG1uMFNaSWNhcjFSNHhzX2cxbGowNFZieXBVQUxRIn0",
                  "aad": "VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc",
                  "encrypted_key": "9iaTop5blWck0Uc_ozrHcl2qWFfKSD6o4c_C941JenqyncVyhPD6wlzoyAQ9BQdb23DGzgSwkc4",
                  "ciphertext": "On1bbT5LwjcoHTUdnST4CxrHQ-LDr3fnKjX07Tkwpg7ZfdXFYTUIO636QxV7FwF28rOlVN14RQdDAOGBuDKuPaUlWeCrmv8RBUNk1VxSLjqH9t-_jkqVZcrDKJId_V8CWu28f8Aj3ZOULDMByyex2yrdO9icyn3zm2DhO6CEQskZywNUiZH1yDaGSS5WhtchdvhI_GznPws3s5VuQECS7B-Iwlm8vZyKFkmfDgtr4wjSKS4fcTwtP_F-7OyYvXgzGMBX2CTdbzArBJ4LKXbjEwWf-UEMNaLksc0LLd-nta6pfhGDB44btYtochVDzA4zcQvW9CfE_9em2h1cpGiQURa2mwmUEatyTE45BpcVZlg_gU5YgJMxreLHSNb9"
                }
            """.trimIndent(),
            compact = "eyJhbGciOiJIUEtFLTUiLCJraWQiOiJWbE1sRkVNaGg0c1JaZG1uMFNaSWNhcjFSNHhzX2cxbGowNFZieXBVQUxRIn0." +
                "rZnCIn9zB_pE5h9x_yH8i7HEGgE8419BEA9p43tL5J1hWOzzEtvB8pX4SsdqTDqMheg9wXwG4Zc..TmMhj_n4VL90wOkc8XfHe" +
                "_PDCopXxf3y9XfH-fcrNSCLaaGYsnGr2N2aZ7h9xEN04oz_fdzL5H7s3hXHLj1Pj9gruRCsKSTj7JwLkbPHUJONxqni6IeJcX7" +
                "6Y6XFpsYWc-JP42bLqTUUpJEnn9tQ1bfsOLphKu5IqqYImrWMhHn6mKp-zx0MP4MzLDP7ekiV17d0fzA3t3cHji5Y1joGfC7qy" +
                "Ld764I9vyfClCABPTEvWoFmgs_Gh9P42SCN9SoVhQTo93NgDxUd4mMEUfcd531xHRUt8Ha9AVnjlTHSEhuHojArPQ9odytAHan" +
                "hU3-1EBPCCZKInagtCOnpmbQ49UMkts0SqJjoH1kzirqwaE6qN2uFz1pResnLntUc.",
        ),
        // A.11 HPKE-5-KE
        AppendixAVector(
            alg = Algorithm.HPKE_5_KE,
            jwkJson = """
                {
                  "kty": "OKP",
                  "crv": "X448",
                  "x": "SCgsstfA1mjLmj64RyHxAjTiNf9X_V4JtsHzFPIL6dDplDoFadwuaM3AEyrPDLPLWrZeyknvjL4",
                  "d": "oD7GBrxRotc1KI9ji-K0eWrvGXCwA2xCwI4Yb367MJseu7W0IegT9qf8-KIfmaPHPncoo78KzNs",
                  "alg": "HPKE-5-KE",
                  "use": "enc",
                  "kid": "aaWgexNI9cl1t1km3gXz-cWbaK3fSGZrQnF53D9PSaQ"
                }
            """.trimIndent(),
            flattenedJson = """
                {
                  "protected": "eyJhbGciOiJIUEtFLTUtS0UiLCJraWQiOiJhYVdnZXhOSTljbDF0MWttM2dYei1jV2JhSzNmU0daclFuRjUzRDlQU2FRIiwiZW5jIjoiQTI1NkdDTSIsImVrIjoiWmRZV0lScTl5THFTY3p6Ny1oX25VWkFIVC1zdVo4d09DcDY1QVVNYUN0WV9ZdE1iZldoTHJDc2pXcS1mMEZRTVdFN2xQQUxfaG5zIn0",
                  "aad": "VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc",
                  "iv": "RBEq5h4tlGQUAb0c",
                  "ciphertext": "p_SAPca5Qn_2KtcZhyxY3QMG6_TiiG6uCn8jRl0fSk5_0du2CqnmYTQGGpCvit7aFdl_IGXKdqukWjSqsKhEcj33J7sVAc2gyghxW-3GVY-ejKJdUZ25g66VYIQzUzq7V8U7MTbGLesozqb61eKkYOliSRmRLuokMD9MioCyGM7kkUzmrhOM2ScdpC6g9gZjbknMlbUlCs117mXK823LAdxVMsbuArZrgyyh4_hqmjWAqM7PC7Ha35pEcA3ioS-9eZwSgzKNFLsa2lgLqYKzJeJy0GftC9kKVu_srnJV3tyirDvgAHmOSs0sSnGSlLKVu3Il8i7qRGmIYSx69hVCGX6vihLOqfG1I1VLNkY",
                  "tag": "fwVENoMLLO4cpAvn_vtrxg",
                  "encrypted_key": "ccsTG2EzsVLztP7542Vxe07BIqcA3V3FkFOW58ntY2qx9K8zxcz8_LWABrUkAmYr"
                }
            """.trimIndent(),
            compact = "eyJhbGciOiJIUEtFLTUtS0UiLCJraWQiOiJhYVdnZXhOSTljbDF0MWttM2dYei1jV2JhSzNmU0daclFuRjUzRDlQU2FRIi" +
                "wiZW5jIjoiQTI1NkdDTSIsImVrIjoiTmFYbG9MSXI5QWJwSnBaY1pFd2d2WVdJcm1EbEJsVDZzdVFmUEp2dHRFeE5kQ2x6QVpT" +
                "eUhNQVpFVEtHc25fbzU4RHlvQlRfdG5NIn0.OSbqI3MBLE-Za6f-HbGMMBRTdOlexA66Sc1OHmQ87bcNmOTu1C-ozuQ3O9bG5n" +
                "0a.p67n2dVwqFUZ2PtZ.WNFqUPwGfkQyP9RfnGlLaPxmNxPvdM47XwlnjPHQJr0DZ6DWTWZrB3Y886qUAj34TdAIxlWxX4OJbe" +
                "9fqywlU57fGBk6Z27KOVx7ZHg3ILCGcnf7_b9nqJLlKJqg8YGNGX_eUD6IkXttvYMnsyc7uPW5DKTGqmr3RzPxCtRMxJckt-pD" +
                "n6rlJCLs_40RdVHBR6KaNnyKP2UNXo-efgdEUHBm03Np5FKk3EPUDjN3e3YoummCeGWWI9apX1rodGWYa65QhDmXafZaIHJJ2-" +
                "JIRfYEIJtya6Oi_WX7DrRIGg0dwjDNCLRo0QGoIod1Twjqcl7kONuEHRtRnLVXrcmiGxcytcIMKS5Kib6nItI.D_0s3aOb2ohF" +
                "7fLlxSR7Ew",
        ),
        // A.12 HPKE-6
        AppendixAVector(
            alg = Algorithm.HPKE_6,
            jwkJson = """
                {
                  "kty": "OKP",
                  "crv": "X448",
                  "x": "wKnPzBmQ6-0gjEaxhJNY6mG0mDDsVZ_Hvah1mYzPDkUWgPRIQXwr32LDjohWSDLTGeIq1HQ5K6E",
                  "d": "LMXuTYqcBW6XUwctj79OVmuuj2P26jBJ8Uaz6d0sae3GrbGOEVYrs6FGBwphzT8ie65RYAz4uNU",
                  "alg": "HPKE-6",
                  "use": "enc",
                  "kid": "bjp4-nQuEki4p5Z7ewD3ScjtBwu3glF6OdfloVMoiew"
                }
            """.trimIndent(),
            flattenedJson = """
                {
                  "protected": "eyJhbGciOiJIUEtFLTYiLCJraWQiOiJianA0LW5RdUVraTRwNVo3ZXdEM1NjanRCd3UzZ2xGNk9kZmxvVk1vaWV3In0",
                  "aad": "VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc",
                  "encrypted_key": "rBiPWmIS81SOhelCXdTXZRuPo3P1bwojxmRJg1pjfzUszzBu8R1gFRB6ys9q3parvYE9iXG1qvk",
                  "ciphertext": "TbXxj9-BYgLgY1MjODWPGeri42N1sLdCFdjeXqs7J41XSeoEhTkI5Yi798SEkisrVEj8mbvLjbZIJGj3B5RgqIEf1H966WzEN5v8lzSOcCe30tFINLRYvapLCf6SZgBq65LNgdh3ESdbWz2lzil4NnRWEvxOTb0hEtWYqNccb2LFZKK3FJ-cwu3AqlDw9jzW6z_DU0_Jvlm81nhVXQWSBXsYtEx934ILrQP_he-YJeIBWCnmhwpyNoaO7sd_rx0E8LpOIgz4qghnc3SmEy57bOl-vh9piCv9kG-Uo-Q1Izf5yOmM5j4u-0uNTTInJPhVoXymUH3CHStxbApPOqqBfYIg6xpBuL3EZWKTzL5MldbsGQojbMzuz5kUm2Zz"
                }
            """.trimIndent(),
            compact = "eyJhbGciOiJIUEtFLTYiLCJraWQiOiJianA0LW5RdUVraTRwNVo3ZXdEM1NjanRCd3UzZ2xGNk9kZmxvVk1vaWV3In0." +
                "LC3EuX-_0LRsjWeC3CAWdjn7rCafsXw8L2SOg77NCiiWiKrzput6yVjqDiNXgwwlUaKrqj8efis..ZGNpmUbZKvTxPDczH_W2n" +
                "IuUauEn8taTkvl05XgPteujObbS2CdIkkkRaxsvEumNTGFtc71nWiEt5_U7BzHTDMf7xCfLNlVorM5pRvVTWziF0jkLA0PUe-P" +
                "PxgnXVZdpAG-QfCZHl3D2suW88G4MEXH9FReIaHRHXB_RP4fsDYqRSEK2i0gOziI7iOwk4yGVCkLkMI5g8aIQVjgIcApJL-1Tu" +
                "lz19hlrGKxMM4gEfB7VLQgO3zpTPD5hhKBc2ofIHffEupwaNlg9fbNk1779wKvLxDbKrBWyxhRMkB-YZt-fgCVqblIc_Y5xdqa" +
                "LErGBgUNpNIqlN4wAuuiB5VJafKZ0jzadtMlFoxsnPTh1Xl02sgR9ZsQl6S-aEdFH.",
        ),
        // A.13 HPKE-7
        AppendixAVector(
            alg = Algorithm.HPKE_7,
            jwkJson = """
                {
                  "kty": "EC",
                  "crv": "P-256",
                  "x": "z860carZ9CSxTjXo7MK65h_TaZX7ipi2iUh_Bh-VP54",
                  "y": "i9X0v8PwcNgbsoMhAz-_W2OPaFU--BQAgWVzJVOfedo",
                  "d": "nklFxo0VoD3POieIKD2I_6O4pyuoX1755y_r8My3kL4",
                  "alg": "HPKE-7",
                  "use": "enc",
                  "kid": "YGdLPiZno0vV3kJKu4kEMQEjK3_upFF2D_lFDf1FFwk"
                }
            """.trimIndent(),
            flattenedJson = """
                {
                  "protected": "eyJhbGciOiJIUEtFLTciLCJraWQiOiJZR2RMUGlabm8wdlYza0pLdTRrRU1RRWpLM191cEZGMkRfbEZEZjFGRndrIn0",
                  "aad": "VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc",
                  "encrypted_key": "BJsgimlSAygpn6mErqMkZcmzVLsX6V9aYArVYAjg2LEi2shWQopeMMr5n4VNH_kCeuqXRd2LtFjQd2eWsXTAcs8",
                  "ciphertext": "ny4HVMntsCPyijVFtO41pSpN_jusNGtAaYjD_glEgkQlnMlJuDyiTbL9_IgWjcmaQv-ahcToh6pussscT37Oki95DB56UEK1sgwv23m54UgDFDS3Q2UI48pRzgsONMJdc46-UjqCXvDgbGZfA7Afn-mCGJZo90Tr2QyDMpevwYv4-Zd6ldw2QrF7pUXXOLUP8yh2Y8qZB7JkyUvN5gH8QIgIcC11a-2-YWWSO3JgpJ4R51YESAOJ6MbaW2otZU7JY9GW7dKpwd3mym6IxJ4onwSvABkmVaFSqxOEBlStSLirlR0sf1q9HK_gn8HHNjlaNNja2yE3C42ESTWAoH1uapvfMaQJE1ZWG7ru77nMBQJPRxAb-dXTUJa3jeVF"
                }
            """.trimIndent(),
            compact = "eyJhbGciOiJIUEtFLTciLCJraWQiOiJZR2RMUGlabm8wdlYza0pLdTRrRU1RRWpLM191cEZGMkRfbEZEZjFGRndrIn0." +
                "BL2AEDUZhRslwuzyKdVKVaGwBpFly_SgLlxy2wTg42Vyfob2tCdv0SgN6OMR16kilUZ17jafK0Gzw0plYKGm08Y..0-DVK3WNJ" +
                "xSSX4hn0KgFlV4vRS4iJLiNCmjl9J4QKCYiOzmdHmWXvB4MS56wOmpVhDbboVIC0wOBxsUlWIXIg6N9DSlu-iwlgiqrVj2v61L" +
                "rX-qjB7MAg0X5DQJSOWg-saAkhf2lEJ4z0meZIdAlY93_vgAUHKoHsSp_EciL28JtLrBU18WHv34eHONzWsVYdj-ycaBqLUAkcf" +
                "YrlNZrVpCR6OdNXkuOmkhqrIZjFEl67VZVY5NfbvyFRAkkqgd42wvATdGk2gw_jDZe1fvzGNuV-e5UCrHQ-5Es2rmsLe-nfeB_" +
                "9iUe-2nZswWS2qndvz6ZANF9Kj2QMJXCLN7RRSLLjP58sxoyDZC8nRBdJxsJKXc8G5eYFLJ1Bc4w.",
        ),
        // A.14 HPKE-7-KE
        AppendixAVector(
            alg = Algorithm.HPKE_7_KE,
            jwkJson = """
                {
                  "kty": "EC",
                  "crv": "P-256",
                  "x": "1nm4Hz__urAJOmnQoT4-Cddab4mIgwNPFpo_mq__Huk",
                  "y": "0zf-qAB9KJP6qgtYNSP6MTdVBxzgBachQ2XdgCsOk8o",
                  "d": "8CpCdkAF51G_YJPb29O3LKLBKTibK4FHWO9lYehzLqE",
                  "alg": "HPKE-7-KE",
                  "use": "enc",
                  "kid": "SMa7O1lSKSi2LJCin1PfZRYA7KGKky5oSfaMO9UOYWA"
                }
            """.trimIndent(),
            flattenedJson = """
                {
                  "protected": "eyJhbGciOiJIUEtFLTctS0UiLCJraWQiOiJTTWE3TzFsU0tTaTJMSkNpbjFQZlpSWUE3S0dLa3k1b1NmYU1POVVPWVdBIiwiZW5jIjoiQTI1NkdDTSIsImVrIjoiQkFyRmpzNzhKekJ0aTM0a2toZ3NCanRHOGFGSWduSDBSclRtczZ2ck00QnVFMUVFajY4RGJBallMenVjWmJnSFpZTk50NjJQOFJTaU5mVWsycjFURFZRIn0",
                  "aad": "VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc",
                  "iv": "sXE8-PM-BegS6637",
                  "ciphertext": "ge8gDn9qTkGUqH53xmrFgSKAqcmduhDJolm9-sm-tQs5HBc2vgCWwCZbeHc3P64tRAYUTqqlAHrgqYaMxT7EIawB_WVr5yAOdMu4zPsysaUikKAG6aZLywpdEaOGn6TxCdTUczJQ59bza8JxscPGzPdko8z73QUBnuYnr1lUlJWy9pWj29mwVwGJA0T9AvQucNdgb8lQEEcpPiaajGSPYIXV6XeKUQlblUstGl1S6dScULaCw5RAX7gAlHmLDMF0QMG8Hpiehok1bfDOE0gRqhlu1ywc69-X_4ESQFc9v4tph7r6nYBdy9qa-dP_qeVBstgDuvud0kcQH6Xmozg9PTAoS-W7_LA7aIuEmuE",
                  "tag": "I7DBYo_2YzG2JC3mWifjFw",
                  "encrypted_key": "BcEhfoYFVMDky_AjhhCCAm97yYO-JgiClODO0rLqq0k0lIPut-RPfaqHKITbK8ng"
                }
            """.trimIndent(),
            compact = "eyJhbGciOiJIUEtFLTctS0UiLCJraWQiOiJTTWE3TzFsU0tTaTJMSkNpbjFQZlpSWUE3S0dLa3k1b1NmYU1POVVPWVdBIi" +
                "wiZW5jIjoiQTI1NkdDTSIsImVrIjoiQkNreC1vcWRkMG9yNTYydXVJdy1ESzl3WnZRYlZMaWs0a1cxQWNXLXhrbTFNelgxMm5C" +
                "WTAyc0J5b252S3ljTmNRZVp1WXh2dmc3RGEwcEQ5WWdOTDRRIn0.w3y9z4g5rGR6jFE0-4fnEzw8ggQB-1ECteJLFkG9VOMsD7" +
                "vUzwjUQocHQpza_rn8._ZHPJxfrMRpRsti3.4-7hvn-TE54CZm2h71DE4B-4m7-162t1GVG8fLfYpotwL5Cit4bO4EcTTZshXp" +
                "FoltYHiyXnkUhTtv6h1yJ691-ZMM8tdYXbNe9W_aYs6yeK8s-taWVZo7Lcbo7foXNRHk2h-Rg8l_JBzDoMojW8pV5SHUekKw4j" +
                "cc88XRyhIRiL1yoQ_nIOrlY2mkvUCcmYaq2JKTwXFp01kM9eWBA_kYj0TdVAKnKEsizphFrSiXipoLDSDx0nFq6JiiXnBoqase" +
                "2U9_zqb1i_76PX7oSUuf_oBJL3PF92qNb1rWjhGij7lpff4eA6BuyW2NX2baxB5qAZB4KZlFT6w2_LXzytVVEdogi7zmfgmSR4" +
                "C-Y.Bdp4d-yiZdsAul1rM2jmAA",
        ),
    )

    @Test
    fun testAppendixATestVectors() = runTest {
        val supported = JsonWebEncryption.supportedHpkeAlgorithms().toSet()
        for (vec in appendixAVectors) {
            if (vec.alg !in supported) continue
            val jwk = Json.decodeFromString(JsonObject.serializer(), vec.jwkJson)
            val expectedKid = jwk["kid"]!!.jsonPrimitive.content
            val privKey = EcPrivateKey.fromJwk(jwk)
            val asymmetricKey = AsymmetricKey.anonymous(
                privateKey = privKey,
                algorithm = privKey.curve.defaultKeyAgreementAlgorithm,
            )

            // 1. Compact Serialization vector
            val compactResult = JsonWebEncryption.decryptRaw(
                jwe = vec.compact,
                recipientKey = asymmetricKey,
                allowedAlgAlgorithms = setOf(vec.alg),
                expectedKid = expectedKid,
            )
            assertEquals(expectedAppendixAPlaintext, compactResult.plaintext.decodeToString(), "Compact ${vec.alg}")
            assertNull(compactResult.aad, "Compact ${vec.alg} should have null aad")
            assertEquals(vec.alg.joseAlgorithmIdentifier, compactResult.joseHeader["alg"]!!.jsonPrimitive.content)
            assertEquals(expectedKid, compactResult.joseHeader["kid"]!!.jsonPrimitive.content)
            assertEquals(0, compactResult.recipientIndex)
            assertEquals(listOf(JsonWebEncryption.RecipientStatus(0, succeeded = true)), compactResult.recipientStatuses)

            // 2. Flattened JWE JSON Serialization vector (with AAD) via raw String
            val jsonStrResult = JsonWebEncryption.decryptJson(
                jweJson = vec.flattenedJson,
                recipientKey = asymmetricKey,
                allowedAlgAlgorithms = setOf(vec.alg),
                expectedKid = expectedKid,
            )
            assertEquals(expectedAppendixAPlaintext, jsonStrResult.plaintext.decodeToString(), "Flattened String ${vec.alg}")
            assertEquals(expectedAppendixAAad, jsonStrResult.aad, "Flattened String ${vec.alg} aad")
            assertEquals(vec.alg.joseAlgorithmIdentifier, jsonStrResult.joseHeader["alg"]!!.jsonPrimitive.content)
            assertEquals(expectedKid, jsonStrResult.joseHeader["kid"]!!.jsonPrimitive.content)

            // 3. Flattened JWE JSON Serialization vector via pre-parsed JsonObject
            val flattenedObj = Json.decodeFromString(JsonObject.serializer(), vec.flattenedJson)
            val jsonObjResult = JsonWebEncryption.decryptJson(
                jwe = flattenedObj,
                recipientKey = asymmetricKey,
                allowedAlgAlgorithms = setOf(vec.alg),
                expectedKid = expectedKid,
            )
            assertEquals(expectedAppendixAPlaintext, jsonObjResult.plaintext.decodeToString(), "Flattened JsonObject ${vec.alg}")
            assertEquals(expectedAppendixAAad, jsonObjResult.aad)
        }
    }

    @Test
    fun testRecipientStructureKat() {
        // draft-ietf-jose-hpke-encrypt-22 Section 6.1.1 example
        val emptyExtra = JsonWebEncryption.buildRecipientStructure(Algorithm.A128GCM)
        assertEquals("4a4f53452d48504b452072637074ff4131323847434dff", emptyExtra.toHex())

        val withExtra = JsonWebEncryption.buildRecipientStructure(
            encAlg = Algorithm.A256GCM,
            recipientExtraInfo = ByteString(0x01, 0x02, 0x03),
        )
        assertEquals("4a4f53452d48504b452072637074ff4132353647434dff010203", withExtra.toHex())
    }

    @Test
    fun testAlgorithmRegistryAndSecureAreaIsolation() = runTest {
        val integrated = listOf(
            Algorithm.HPKE_0 to "HPKE-0",
            Algorithm.HPKE_1 to "HPKE-1",
            Algorithm.HPKE_2 to "HPKE-2",
            Algorithm.HPKE_3 to "HPKE-3",
            Algorithm.HPKE_4 to "HPKE-4",
            Algorithm.HPKE_5 to "HPKE-5",
            Algorithm.HPKE_6 to "HPKE-6",
            Algorithm.HPKE_7 to "HPKE-7",
        )
        val keyEnc = listOf(
            Algorithm.HPKE_0_KE to "HPKE-0-KE",
            Algorithm.HPKE_1_KE to "HPKE-1-KE",
            Algorithm.HPKE_2_KE to "HPKE-2-KE",
            Algorithm.HPKE_3_KE to "HPKE-3-KE",
            Algorithm.HPKE_5_KE to "HPKE-5-KE",
            Algorithm.HPKE_7_KE to "HPKE-7-KE",
        )
        for ((alg, jose) in integrated) {
            assertEquals(alg, Algorithm.fromJoseAlgorithmIdentifier(jose))
            assertTrue(alg.fullySpecified)
            assertTrue(alg.isJoseHpke)
            assertTrue(alg.isJoseHpkeIntegrated)
            assertFalse(alg.isJoseHpkeKeyEncryption)
            assertNotNull(alg.hpkeCipherSuite)
            assertNull(alg.curve)
        }
        for ((alg, jose) in keyEnc) {
            assertEquals(alg, Algorithm.fromJoseAlgorithmIdentifier(jose))
            assertTrue(alg.fullySpecified)
            assertTrue(alg.isJoseHpke)
            assertFalse(alg.isJoseHpkeIntegrated)
            assertTrue(alg.isJoseHpkeKeyEncryption)
            assertNotNull(alg.hpkeCipherSuite)
            assertNull(alg.curve)
        }
        assertEquals(Algorithm.ECDH_ES, Algorithm.fromJoseAlgorithmIdentifier("ECDH-ES"))
        assertFalse(Algorithm.ECDH_ES.fullySpecified)
        assertFalse(Algorithm.ECDH_ES.isJoseHpke)
        assertNull(Algorithm.ECDH_ES.hpkeCipherSuite)

        // Removed algorithms from draft-22 must not be registered.
        assertFailsWith<IllegalArgumentException> { Algorithm.fromJoseAlgorithmIdentifier("HPKE-4-KE") }
        assertFailsWith<IllegalArgumentException> { Algorithm.fromJoseAlgorithmIdentifier("HPKE-6-KE") }

        // SecureAreas must NOT advertise JWE algorithms as key-creation algorithms.
        val sa = SoftwareSecureArea.create(EphemeralStorage())
        val saAlgs = sa.supportedAlgorithms.toSet()
        assertFalse(Algorithm.ECDH_ES in saAlgs)
        for ((alg, _) in integrated + keyEnc) {
            assertFalse(alg in saAlgs, "SoftwareSecureArea must not advertise $alg")
        }
    }

    private suspend fun createHpkeRecipient(alg: Algorithm): Pair<PrivateKey, AsymmetricKey> {
        val kem = alg.hpkeCipherSuite!!.kem
        return when {
            kem.curve != null -> {
                val priv = Crypto.createEcPrivateKey(kem.curve)
                priv to AsymmetricKey.anonymous(
                    privateKey = priv,
                    algorithm = kem.curve.defaultKeyAgreementAlgorithm,
                )
            }
            kem.kemAlgorithm?.isMlKem == true -> {
                val priv = Crypto.createMlKemPrivateKey(kem.kemAlgorithm)
                priv to AsymmetricKey.anonymous(privateKey = priv, algorithm = kem.kemAlgorithm)
            }
            kem.kemAlgorithm?.isHybridKem == true -> {
                val priv = Crypto.createHybridKemPrivateKey(kem.kemAlgorithm)
                priv to AsymmetricKey.anonymous(privateKey = priv, algorithm = kem.kemAlgorithm)
            }
            else -> error("Unsupported HPKE KEM for $alg: $kem")
        }
    }

    @Test
    fun testRoundTripAllIntegratedAlgorithms() = runTest {
        val binaryPayload = ByteString(0x00, 0x01, 0x02, 0x7F, 0x80.toByte(), 0xFF.toByte())
        val claims = buildJsonObject {
            put("sub", "alice")
            put("count", 42)
        }
        val info = "application-context-info".encodeToByteString()
        val aad = "outer-jwe-aad".encodeToByteString()
        val pskKey = SecretKey(ByteArray(32) { (it + 11).toByte() })
        val psk = JsonWebEncryption.Psk(id = "psk-id-1".encodeToByteString(), key = pskKey)

        try {
            for (alg in JsonWebEncryption.supportedHpkeIntegratedAlgorithms()) {
                val (recipientPriv, recipientKey) = createHpkeRecipient(alg)

                // Compact raw binary (base mode)
                val compactBin = JsonWebEncryption.encryptHpke(
                    plaintext = binaryPayload,
                    recipientPublicKey = recipientPriv.publicKey,
                    alg = alg,
                    kid = "k-int",
                    info = info,
                )
                val parts = compactBin.split(".")
                assertEquals(5, parts.size)
                assertTrue(parts[2].isEmpty(), "IV must be empty for Integrated Encryption")
                assertTrue(parts[4].isEmpty(), "Tag must be empty for Integrated Encryption")
                val decBin = JsonWebEncryption.decryptRaw(
                    jwe = compactBin,
                    recipientKey = recipientKey,
                    allowedAlgAlgorithms = setOf(alg),
                    expectedKid = "k-int",
                    info = info,
                )
                assertEquals(binaryPayload, decBin.plaintext)
                assertNull(decBin.joseHeader["enc"])
                assertNull(decBin.joseHeader["ek"])

                // Compact JsonObject + compression + mode_psk
                val compactClaims = JsonWebEncryption.encryptHpke(
                    claimsSet = claims,
                    recipientPublicKey = recipientPriv.publicKey,
                    alg = alg,
                    kid = "k-psk",
                    info = info,
                    psk = psk,
                    compressionLevel = 5,
                    protectedHeaderAdditionalClaims = buildJsonObject { put("typ", "JWT") },
                )
                assertEquals(
                    claims,
                    JsonWebEncryption.decrypt(
                        encryptedJwt = compactClaims,
                        recipientKey = recipientKey,
                        allowedAlgAlgorithms = setOf(alg),
                        expectedKid = "k-psk",
                        info = info,
                        psk = psk,
                    )
                )
                // Also verify pskResolver path
                assertEquals(
                    claims,
                    JsonWebEncryption.decrypt(
                        encryptedJwt = compactClaims,
                        recipientKey = recipientKey,
                        allowedAlgAlgorithms = setOf(alg),
                        info = info,
                        pskResolver = { id -> if (id == psk.id) pskKey else null },
                        requirePsk = true,
                    )
                )

                // Flattened JSON with AAD and mode_psk
                val flattened = JsonWebEncryption.encryptFlattenedJson(
                    plaintext = binaryPayload,
                    recipientPublicKey = recipientPriv.publicKey,
                    alg = alg,
                    aad = aad,
                    kid = "k-flat",
                    info = info,
                    psk = psk,
                    unprotectedHeader = buildJsonObject { put("custom_unprot", "v1") },
                )
                assertNull(flattened["iv"])
                assertNull(flattened["tag"])
                val decFlat = JsonWebEncryption.decryptJson(
                    jweJson = Json.encodeToString(flattened),
                    recipientKey = recipientKey,
                    allowedAlgAlgorithms = setOf(alg),
                    expectedKid = "k-flat",
                    info = info,
                    psk = psk,
                )
                assertEquals(binaryPayload, decFlat.plaintext)
                assertEquals(aad, decFlat.aad)
                assertEquals("v1", decFlat.joseHeader["custom_unprot"]!!.jsonPrimitive.content)

                recipientPriv.close()
            }
        } finally {
            pskKey.close()
        }
    }

    @Test
    fun testRoundTripAllKeyEncryptionAndEncCombinations() = runTest {
        val claims = buildJsonObject {
            put("msg", "hello key encryption")
            put("ok", true)
        }
        val extraInfo = "recipient-ctx-v1".encodeToByteString()
        val aad = "ke-aad-bytes".encodeToByteString()
        val pskKey = SecretKey(ByteArray(32) { (it + 37).toByte() })
        val psk = JsonWebEncryption.Psk(id = "ke-psk-42".encodeToByteString(), key = pskKey)

        try {
            val supportedEncs = JsonWebEncryption.supportedEncAlgorithms()
            for (alg in JsonWebEncryption.supportedHpkeKeyEncryptionAlgorithms()) {
                val (recipientPriv, recipientKey) = createHpkeRecipient(alg)

                for (encAlg in supportedEncs) {
                    val compact = JsonWebEncryption.encryptHpke(
                        claimsSet = claims,
                        recipientPublicKey = recipientPriv.publicKey,
                        alg = alg,
                        encAlg = encAlg,
                        kid = "k-ke",
                        info = extraInfo,
                        psk = psk,
                    )
                    val decrypted = JsonWebEncryption.decrypt(
                        encryptedJwt = compact,
                        recipientKey = recipientKey,
                        allowedAlgAlgorithms = setOf(alg),
                        allowedEncAlgorithms = setOf(encAlg),
                        expectedKid = "k-ke",
                        info = extraInfo,
                        psk = psk,
                    )
                    assertEquals(claims, decrypted)
                }

                // Flattened JSON with AAD + compression
                val encAlg = supportedEncs.first()
                val flattened = JsonWebEncryption.encryptFlattenedJson(
                    claimsSet = claims,
                    recipientPublicKey = recipientPriv.publicKey,
                    alg = alg,
                    encAlg = encAlg,
                    aad = aad,
                    kid = "k-ke-flat",
                    info = extraInfo,
                    compressionLevel = 6,
                )
                val decFlat = JsonWebEncryption.decryptJson(
                    jweJson = Json.encodeToString(flattened),
                    recipientKey = recipientKey,
                    allowedAlgAlgorithms = setOf(alg),
                    allowedEncAlgorithms = setOf(encAlg),
                    expectedKid = "k-ke-flat",
                    info = extraInfo,
                )
                assertEquals(claims, decFlat.plaintextAsJsonObject())
                assertEquals(aad, decFlat.aad)

                recipientPriv.close()
            }
        } finally {
            pskKey.close()
        }
    }

    @Test
    fun testMultiRecipientGeneralJsonSerialization() = runTest {
        val p256Priv = Crypto.createEcPrivateKey(EcCurve.P256)
        val p384Priv = Crypto.createEcPrivateKey(EcCurve.P384)
        val x25519Priv = Crypto.createEcPrivateKey(EcCurve.X25519)
        val p256Key = AsymmetricKey.anonymous(p256Priv, Algorithm.ECDH_P256)
        val p384Key = AsymmetricKey.anonymous(p384Priv, Algorithm.ECDH_P384)
        val x25519Key = AsymmetricKey.anonymous(x25519Priv, Algorithm.ECDH_X25519)
        val extraInfo = "shared-extra-info".encodeToByteString()
        val aad = "multi-recipient-aad".encodeToByteString()
        val payload = "Multi-recipient secret message!".encodeToByteString()

        try {
            val generalJwe = JsonWebEncryption.encryptGeneralJson(
                plaintext = payload,
                encAlg = Algorithm.A256GCM,
                recipients = listOf(
                    JsonWebEncryption.Recipient(
                        algorithm = Algorithm.HPKE_0_KE,
                        publicKey = p256Priv.publicKey,
                        kid = "alice-p256",
                        extraInfo = extraInfo,
                    ),
                    JsonWebEncryption.Recipient(
                        algorithm = Algorithm.HPKE_1_KE,
                        publicKey = p384Priv.publicKey,
                        kid = "bob-p384",
                        extraInfo = extraInfo,
                    ),
                    JsonWebEncryption.Recipient(
                        algorithm = Algorithm.HPKE_3_KE,
                        publicKey = x25519Priv.publicKey,
                        kid = "carol-x25519",
                        extraInfo = extraInfo,
                    ),
                ),
                aad = aad,
                compressionLevel = 5,
            )
            val generalJsonStr = Json.encodeToString(generalJwe)

            // Bob decrypts using only his key -> recipientIndex = 1
            val bobResult = JsonWebEncryption.decryptJson(
                jweJson = generalJsonStr,
                recipientKey = p384Key,
                info = extraInfo,
            )
            assertEquals(payload, bobResult.plaintext)
            assertEquals(aad, bobResult.aad)
            assertEquals(1, bobResult.recipientIndex)
            assertEquals(3, bobResult.recipientStatuses.size)
            assertFalse(bobResult.recipientStatuses[0].succeeded)
            assertTrue(bobResult.recipientStatuses[1].succeeded)
            assertFalse(bobResult.recipientStatuses[2].succeeded)

            // Multi-key decryption holding Alice + Carol's keys -> statuses [true, false, true]
            val multiResult = JsonWebEncryption.decryptJson(
                jweJson = generalJsonStr,
                recipientKeys = listOf(p256Key, x25519Key),
                info = extraInfo,
            )
            assertEquals(payload, multiResult.plaintext)
            assertEquals(0, multiResult.recipientIndex)
            assertTrue(multiResult.recipientStatuses[0].succeeded)
            assertFalse(multiResult.recipientStatuses[1].succeeded)
            assertTrue(multiResult.recipientStatuses[2].succeeded)

            // Prepend an unrelated RSA-OAEP-256 recipient (per draft Section 6) and ensure HPKE recipient still decrypts
            val existingRecipients = generalJwe["recipients"]!!.jsonArray
            val mixedJwe = buildJsonObject {
                generalJwe.forEach { (k, v) ->
                    if (k != "recipients") put(k, v)
                }
                put(
                    "recipients",
                    buildJsonArray {
                        add(
                            buildJsonObject {
                                put("header", buildJsonObject {
                                    put("alg", "RSA-OAEP-256")
                                    put("kid", "rsa-recipient")
                                })
                                put("encrypted_key", ByteString(ByteArray(256) { 7 }).toBase64Url())
                            }
                        )
                        existingRecipients.forEach { add(it) }
                    }
                )
            }
            val mixedResult = JsonWebEncryption.decryptJson(
                jweJson = Json.encodeToString(mixedJwe),
                recipientKey = p256Key,
                info = extraInfo,
            )
            assertEquals(payload, mixedResult.plaintext)
            assertEquals(1, mixedResult.recipientIndex)
            assertFalse(mixedResult.recipientStatuses[0].succeeded)
            assertTrue(mixedResult.recipientStatuses[1].succeeded)
        } finally {
            p256Priv.close()
            p384Priv.close()
            x25519Priv.close()
        }
    }

    @Test
    fun testFlattenedJsonEcdhEsRoundTrip() = runTest {
        val priv = Crypto.createEcPrivateKey(EcCurve.P256)
        val key = AsymmetricKey.anonymous(priv, Algorithm.ECDH_P256)
        val claims = buildJsonObject { put("hello", "ecdh-es-flattened") }
        val aad = "ecdh-aad".encodeToByteString()
        val apu = "alice".encodeToByteString()
        val apv = "bob".encodeToByteString()
        try {
            val flattened = JsonWebEncryption.encryptFlattenedJson(
                claimsSet = claims,
                recipientPublicKey = priv.publicKey,
                alg = Algorithm.ECDH_ES,
                encAlg = Algorithm.A128GCM,
                aad = aad,
                kid = "ecdh-1",
                apu = apu,
                apv = apv,
                compressionLevel = 4,
            )
            val result = JsonWebEncryption.decryptJson(
                jweJson = Json.encodeToString(flattened),
                recipientKey = key,
                allowedAlgAlgorithms = setOf(Algorithm.ECDH_ES),
                allowedEncAlgorithms = setOf(Algorithm.A128GCM),
                expectedKid = "ecdh-1",
                expectedApv = apv,
                requireApv = true,
            )
            assertEquals(claims, result.plaintextAsJsonObject())
            assertEquals(aad, result.aad)
        } finally {
            priv.close()
        }
    }

    @Test
    fun testRemovedDraft22AlgorithmsRejected() = runTest {
        // HPKE-4-KE and HPKE-6-KE were removed in draft-ietf-jose-hpke-encrypt-22.
        val x25519Priv = Crypto.createEcPrivateKey(EcCurve.X25519)
        val x25519Key = AsymmetricKey.anonymous(x25519Priv, Algorithm.ECDH_X25519)
        val hpke4KeCompact =
            "eyJhbGciOiJIUEtFLTQtS0UiLCJraWQiOiJZSjR5am53QVBCaVBnLXM5YkZMamhsX1NBeXhYTmtwZTJiQTlHbDFLa1R3IiwiZW5j" +
                "IjoiQTI1NkdDTSIsImVrIjoiOWQ0RG1iRjlnd0pjYjNGUzdKeDREMzJmLUt5ajVkR2trUEwxZV9VdGRsOCJ9.OfsTC0qyAC2" +
                "nF2yusu0Dsuz5Q_8Dj8ZJTJ4849pE_ya5c4hdCKx3Nsi2iDX6Ihuw.tkzljZ9VnaasoZgP.UJGELopuWvUqOX5_FwOylfiRV" +
                "GDBZ9MEuGKP5WZryuC_C4Jabm375-9FPqe_Lq5p6nCX8ANmKGz9l0ASWN3tn71NfgijAbBAWhM9T-KZcnrubObZGT7yw73Ud" +
                "dI-k8aY2J4zO2j911JbBJHrk6CmDHZHeV_FQBDngPB5fg-0GY7SXu66vEBJJVn1nYgDTxVgldAgOEryfwweOghqJt0Or4nCJ" +
                "gI0cFdEXxz9yPMSXsD5kKH_ae12iuNj8QGRj7CL0vVoQ81lbTvLhOc5_OKp0B17V2WIEyV4in6FHE8wmw4TirSnNu-TT9dMD" +
                "og5gEMItK2i39HHimtm8JTEBPWfOw9sCmMvkvk034z_yng.fQ0RkjaufCkmT_YkbHcn5Q"
        val hpke4KeFlattened = """
            {
              "protected": "eyJhbGciOiJIUEtFLTQtS0UiLCJraWQiOiJZSjR5am53QVBCaVBnLXM5YkZMamhsX1NBeXhYTmtwZTJiQTlHbDFLa1R3IiwiZW5jIjoiQTI1NkdDTSIsImVrIjoiaFlQREVkNVFHX1p0N2plUVJlUWV5UXM2alhnbTdzSG5hOEdCWGM1emlHZyJ9",
              "aad": "VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc",
              "iv": "Q6ghT_T-ekzU-ubv",
              "ciphertext": "FMwgTqXftAE2lENAgnoQD9tObqWUWHATOTl7SXrUqmwX0jjhXObcRjFT73QFH9KVdcEzQROLAIWnrEnyfCbjwhM6Leiwq-xw8VgHS3f9xxCcS407gyZ0Sv8qAPgsnusNUEBOQ5lxXJCNNZ_Z_CANxOCct5CiZUtZumTMp2x-vzIkHWxtXG1NRbLgRbHJg9SVBs69-6q7Lp8vGJKHkivtDNVVOfuyGC_GM8HX4bdmadsQpCa_spT8g5RVZ13TKqrBYc9u2HJNt7km0lCqQHCM0rBODrmAvCNuTCWp-Cwklkbg19ovTzAskfXJFvxAhj0ipTaWKGXVPMSdAh1fhsxdyl03HoS4bN8zMoT-NYg",
              "tag": "LG7QdrXWME2XEyln5Hu5SA",
              "encrypted_key": "MgJbcJi5vnrj23QyoNwOq_I_w0K4vsvDnctDl0LCKC35jWTG0EQA7dCYQj8JTh1F"
            }
        """.trimIndent()
        try {
            assertFailsWith<IllegalArgumentException> { JsonWebEncryption.decryptRaw(hpke4KeCompact, x25519Key) }
            assertFailsWith<IllegalArgumentException> { JsonWebEncryption.decryptJson(hpke4KeFlattened, x25519Key) }
        } finally {
            x25519Priv.close()
        }
    }

    @Test
    fun testPolicyAndPskChecksRunBeforeKeyAgreement() = runTest {
        val sa = SoftwareSecureArea.create(EphemeralStorage())
        val lockedKeyInfo = sa.createKey(
            alias = "locked-hpke-key",
            createKeySettings = SoftwareCreateKeySettings.Builder()
                .setAlgorithm(Algorithm.ECDH_P256)
                .setPassphraseRequired(true, "1234", null)
                .build()
        )
        val lockedSaKey = AsymmetricKey.anonymous(
            secureArea = sa,
            alias = lockedKeyInfo.alias,
            algorithm = Algorithm.ECDH_P256,
        )
        val pubKey = lockedKeyInfo.publicKey as EcPublicKey
        val claims = buildJsonObject { put("secret", "data") }
        val pskKey = SecretKey(ByteArray(32) { (it + 3).toByte() })
        val psk = JsonWebEncryption.Psk(id = "my-psk".encodeToByteString(), key = pskKey)
        val wrongPsk = JsonWebEncryption.Psk(id = "other-psk".encodeToByteString(), key = pskKey)

        try {
            val baseCompact = JsonWebEncryption.encryptHpke(
                claimsSet = claims,
                recipientPublicKey = pubKey,
                alg = Algorithm.HPKE_0,
                kid = "k1",
            )
            val pskCompact = JsonWebEncryption.encryptHpke(
                claimsSet = claims,
                recipientPublicKey = pubKey,
                alg = Algorithm.HPKE_0,
                kid = "k1",
                psk = psk,
            )
            val keFlattened = JsonWebEncryption.encryptFlattenedJson(
                claimsSet = claims,
                recipientPublicKey = pubKey,
                alg = Algorithm.HPKE_0_KE,
                encAlg = Algorithm.A128GCM,
                kid = "k1",
            )
            val keFlattenedStr = Json.encodeToString(keFlattened)
            val generalMulti = JsonWebEncryption.encryptGeneralJson(
                claimsSet = claims,
                encAlg = Algorithm.A128GCM,
                recipients = listOf(
                    JsonWebEncryption.Recipient(Algorithm.HPKE_0_KE, pubKey, kid = "k1"),
                    JsonWebEncryption.Recipient(Algorithm.HPKE_1_KE, Crypto.createEcPrivateKey(EcCurve.P384).publicKey, kid = "k2"),
                ),
            )

            // Positive controls: valid policy reaches keyAgreement and propagates KeyLockedException
            assertFailsWith<KeyLockedException> {
                JsonWebEncryption.decrypt(baseCompact, lockedSaKey)
            }
            assertFailsWith<KeyLockedException> {
                JsonWebEncryption.decryptRaw(baseCompact, lockedSaKey)
            }
            assertFailsWith<KeyLockedException> {
                JsonWebEncryption.decryptJson(keFlattenedStr, lockedSaKey)
            }
            assertFailsWith<KeyLockedException> {
                JsonWebEncryption.decryptJson(generalMulti, lockedSaKey)
            }

            // Disallowed alg rejected BEFORE keyAgreement across all entry points
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decrypt(baseCompact, lockedSaKey, allowedAlgAlgorithms = setOf(Algorithm.ECDH_ES))
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decryptRaw(baseCompact, lockedSaKey, allowedAlgAlgorithms = setOf(Algorithm.HPKE_7))
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decryptJson(keFlattenedStr, lockedSaKey, allowedAlgAlgorithms = setOf(Algorithm.HPKE_0))
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decryptJson(keFlattened, lockedSaKey, allowedAlgAlgorithms = setOf(Algorithm.ECDH_ES))
            }

            // Non-null allowedEncAlgorithms rejects Integrated Encryption BEFORE keyAgreement
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decrypt(baseCompact, lockedSaKey, allowedEncAlgorithms = setOf(Algorithm.A128GCM))
            }
            // Disallowed enc rejects Key Encryption BEFORE keyAgreement
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decryptJson(keFlattenedStr, lockedSaKey, allowedEncAlgorithms = setOf(Algorithm.A256GCM))
            }

            // Expected kid mismatch rejected BEFORE keyAgreement
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decrypt(baseCompact, lockedSaKey, expectedKid = "wrong")
            }

            // PSK downgrade (mode_base JWE when psk or pskResolver supplied with default requirePsk)
            // rejected BEFORE keyAgreement across decrypt, decryptRaw, and decryptJson
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decrypt(baseCompact, lockedSaKey, psk = psk)
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decrypt(baseCompact, lockedSaKey, pskResolver = { pskKey })
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decryptRaw(baseCompact, lockedSaKey, pskResolver = { pskKey })
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decryptJson(keFlattenedStr, lockedSaKey, pskResolver = { pskKey })
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decryptJson(keFlattened, lockedSaKey, pskResolver = { pskKey })
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decrypt(baseCompact, lockedSaKey, psk = psk, requirePsk = false)
            }

            // Missing PSK (mode_psk JWE when no psk supplied / wrong psk_id / resolver returns null) rejected BEFORE keyAgreement
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decrypt(pskCompact, lockedSaKey)
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decrypt(pskCompact, lockedSaKey, psk = wrongPsk)
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decrypt(pskCompact, lockedSaKey, pskResolver = { null })
            }

            // PSK downgrade to ECDH-ES rejected BEFORE keyAgreement (including pskResolver default requirePsk)
            val ecdhCompact = JsonWebEncryption.encrypt(
                claimsSet = claims,
                recipientPublicKey = pubKey,
                encAlg = Algorithm.A128GCM,
                apu = null,
                apv = null,
            )
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decrypt(ecdhCompact, lockedSaKey, psk = psk)
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decrypt(ecdhCompact, lockedSaKey, pskResolver = { pskKey })
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decryptRaw(ecdhCompact, lockedSaKey, pskResolver = { pskKey })
            }

            // Opportunistic mode_base with explicit requirePsk=false reaches keyAgreement (KeyLockedException)
            assertFailsWith<KeyLockedException> {
                JsonWebEncryption.decrypt(
                    baseCompact,
                    lockedSaKey,
                    pskResolver = { pskKey },
                    requirePsk = false,
                )
            }
            assertFailsWith<KeyLockedException> {
                JsonWebEncryption.decrypt(
                    ecdhCompact,
                    lockedSaKey,
                    pskResolver = { pskKey },
                    requirePsk = false,
                )
            }

            // Curve mismatch (P-384 JWE with P-256 locked key) rejected BEFORE keyAgreement
            val p384Compact = JsonWebEncryption.encryptHpke(
                claimsSet = claims,
                recipientPublicKey = Crypto.createEcPrivateKey(EcCurve.P384).publicKey,
                alg = Algorithm.HPKE_1,
            )
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decrypt(p384Compact, lockedSaKey)
            }
        } finally {
            pskKey.close()
        }
    }

    @Test
    fun testStrictWireParsingAndStructuralRejections() = runTest {
        val priv = Crypto.createEcPrivateKey(EcCurve.P256)
        val key = AsymmetricKey.anonymous(priv, Algorithm.ECDH_P256)
        val payload = "hello".encodeToByteString()

        try {
            val validIntegrated = JsonWebEncryption.encryptHpke(
                plaintext = payload,
                recipientPublicKey = priv.publicKey,
                alg = Algorithm.HPKE_0,
            )
            val validIntParts = validIntegrated.split(".")

            // Non-empty IV or Tag rejected in Integrated Encryption
            val badIv = "${validIntParts[0]}.${validIntParts[1]}.AAAA.${validIntParts[3]}."
            val badTag = "${validIntParts[0]}.${validIntParts[1]}..${validIntParts[3]}.AAAA"
            assertFailsWith<IllegalArgumentException> { JsonWebEncryption.decryptRaw(badIv, key) }
            assertFailsWith<IllegalArgumentException> { JsonWebEncryption.decryptRaw(badTag, key) }

            // Padded base64url ('=') or whitespace rejected
            val paddedCompact = "${validIntParts[0]}=.${validIntParts[1]}..${validIntParts[3]}."
            val whitespaceCompact = "${validIntParts[0]}.${validIntParts[1]}..${validIntParts[3]}\n."
            assertFailsWith<IllegalArgumentException> { JsonWebEncryption.decryptRaw(paddedCompact, key) }
            assertFailsWith<IllegalArgumentException> { JsonWebEncryption.decryptRaw(whitespaceCompact, key) }

            // Invalid UTF-8 in protected header rejected
            val badUtf8Prot = ByteString(0xFF.toByte(), 0xFE.toByte()).toBase64Url()
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decryptRaw("$badUtf8Prot.${validIntParts[1]}..${validIntParts[3]}.", key)
            }

            // Duplicate JSON keys in protected header (plain & unicode-escaped \u0061lg) rejected
            val dupProt1 = """{"alg":"HPKE-0","alg":"HPKE-7"}""".encodeToByteString().toBase64Url()
            val dupProt2 = """{"alg":"HPKE-0","\u0061lg":"HPKE-0"}""".encodeToByteString().toBase64Url()
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decryptRaw("$dupProt1.${validIntParts[1]}..${validIntParts[3]}.", key)
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decryptRaw("$dupProt2.${validIntParts[1]}..${validIntParts[3]}.", key)
            }

            // Integrated Encryption with 'enc' or 'ek' present rejected
            val intWithEnc = """{"alg":"HPKE-0","enc":"A128GCM"}""".encodeToByteString().toBase64Url()
            val intWithEk = """{"alg":"HPKE-0","ek":"${validIntParts[1]}"}""".encodeToByteString().toBase64Url()
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decryptRaw("$intWithEnc.${validIntParts[1]}..${validIntParts[3]}.", key)
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decryptRaw("$intWithEk.${validIntParts[1]}..${validIntParts[3]}.", key)
            }

            // Integrated Encryption with 'alg' or 'psk_id' in unprotected header rejected
            val flatUnprotAlg = """
                {
                  "unprotected": {"alg": "HPKE-0"},
                  "encrypted_key": "${validIntParts[1]}",
                  "ciphertext": "${validIntParts[3]}"
                }
            """.trimIndent()
            assertFailsWith<IllegalArgumentException> { JsonWebEncryption.decryptJson(flatUnprotAlg, key) }

            val flatUnprotPsk = """
                {
                  "protected": "${validIntParts[0]}",
                  "unprotected": {"psk_id": "YWJj"},
                  "encrypted_key": "${validIntParts[1]}",
                  "ciphertext": "${validIntParts[3]}"
                }
            """.trimIndent()
            val pskKey = SecretKey(ByteArray(32) { 9 })
            try {
                assertFailsWith<IllegalArgumentException> {
                    JsonWebEncryption.decryptJson(
                        flatUnprotPsk,
                        key,
                        psk = JsonWebEncryption.Psk("abc".encodeToByteString(), pskKey),
                    )
                }
            } finally {
                pskKey.close()
            }

            // Duplicate keys in outer JSON string & cross-header overlap rejected
            val dupOuterJson = """
                {
                  "protected": "${validIntParts[0]}",
                  "encrypted_key": "${validIntParts[1]}",
                  "ciphertext": "${validIntParts[3]}",
                  "ciphertext": "${validIntParts[3]}"
                }
            """.trimIndent()
            assertFailsWith<IllegalArgumentException> { JsonWebEncryption.decryptJson(dupOuterJson, key) }

            val overlapHeaderJson = """
                {
                  "protected": "${"""{"alg":"HPKE-0","kid":"k1"}""".encodeToByteString().toBase64Url()}",
                  "unprotected": {"kid": "k2"},
                  "encrypted_key": "${validIntParts[1]}",
                  "ciphertext": "${validIntParts[3]}"
                }
            """.trimIndent()
            assertFailsWith<IllegalArgumentException> { JsonWebEncryption.decryptJson(overlapHeaderJson, key) }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decryptJson(
                    Json.decodeFromString(JsonObject.serializer(), overlapHeaderJson),
                    key,
                )
            }

            // 'crit' or 'zip' in unprotected header rejected
            val unprotCritJson = """
                {
                  "protected": "${validIntParts[0]}",
                  "unprotected": {"crit": ["x"]},
                  "encrypted_key": "${validIntParts[1]}",
                  "ciphertext": "${validIntParts[3]}"
                }
            """.trimIndent()
            val unprotZipJson = """
                {
                  "protected": "${validIntParts[0]}",
                  "unprotected": {"zip": "DEF"},
                  "encrypted_key": "${validIntParts[1]}",
                  "ciphertext": "${validIntParts[3]}"
                }
            """.trimIndent()
            assertFailsWith<IllegalArgumentException> { JsonWebEncryption.decryptJson(unprotCritJson, key) }
            assertFailsWith<IllegalArgumentException> { JsonWebEncryption.decryptJson(unprotZipJson, key) }

            // General JSON with top-level 'header' or 'encrypted_key' alongside 'recipients' rejected
            val badGeneralJson = """
                {
                  "protected": "${validIntParts[0]}",
                  "encrypted_key": "${validIntParts[1]}",
                  "ciphertext": "${validIntParts[3]}",
                  "recipients": [{"encrypted_key": "${validIntParts[1]}"}]
                }
            """.trimIndent()
            assertFailsWith<IllegalArgumentException> { JsonWebEncryption.decryptJson(badGeneralJson, key) }

            // Integrated Encryption with multiple recipients rejected (draft Section 7.2 Step 7)
            val multiIntJson = """
                {
                  "protected": "${validIntParts[0]}",
                  "ciphertext": "${validIntParts[3]}",
                  "recipients": [
                    {"encrypted_key": "${validIntParts[1]}"},
                    {"encrypted_key": "${validIntParts[1]}"}
                  ]
                }
            """.trimIndent()
            assertFailsWith<IllegalArgumentException> { JsonWebEncryption.decryptJson(multiIntJson, key) }

            // ECDH-ES with multiple recipients rejected
            val ecdhMultiJson = """
                {
                  "protected": "${"""{"alg":"ECDH-ES","enc":"A128GCM"}""".encodeToByteString().toBase64Url()}",
                  "iv": "${ByteString(ByteArray(12)).toBase64Url()}",
                  "ciphertext": "${ByteString(ByteArray(16)).toBase64Url()}",
                  "tag": "${ByteString(ByteArray(16)).toBase64Url()}",
                  "recipients": [{}, {}]
                }
            """.trimIndent()
            assertFailsWith<IllegalArgumentException> { JsonWebEncryption.decryptJson(ecdhMultiJson, key) }

            // maxRecipients bound enforced
            val generalKe = JsonWebEncryption.encryptGeneralJson(
                plaintext = payload,
                encAlg = Algorithm.A128GCM,
                recipients = listOf(
                    JsonWebEncryption.Recipient(Algorithm.HPKE_0_KE, priv.publicKey),
                    JsonWebEncryption.Recipient(Algorithm.HPKE_0_KE, priv.publicKey),
                ),
            )
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decryptJson(generalKe, key, maxRecipients = 1)
            }

            // Tampered AAD and wrong info fail cryptographic verification (IllegalStateException)
            val flatWithAad = JsonWebEncryption.encryptFlattenedJson(
                plaintext = payload,
                recipientPublicKey = priv.publicKey,
                alg = Algorithm.HPKE_0,
                aad = "real-aad".encodeToByteString(),
                info = "real-info".encodeToByteString(),
            )
            val tamperedAad = buildJsonObject {
                flatWithAad.forEach { (k, v) ->
                    if (k == "aad") put("aad", "fake-aad".encodeToByteString().toBase64Url()) else put(k, v)
                }
            }
            assertFailsWith<IllegalStateException> {
                JsonWebEncryption.decryptJson(tamperedAad, key, info = "real-info".encodeToByteString())
            }
            assertFailsWith<IllegalStateException> {
                JsonWebEncryption.decryptJson(flatWithAad, key, info = "wrong-info".encodeToByteString())
            }

            // Wrong PSK secret fails cryptographic verification
            val realPskKey = SecretKey(ByteArray(32) { 1 })
            val wrongPskKey = SecretKey(ByteArray(32) { 2 })
            try {
                val pskJwe = JsonWebEncryption.encryptHpke(
                    plaintext = payload,
                    recipientPublicKey = priv.publicKey,
                    alg = Algorithm.HPKE_0,
                    psk = JsonWebEncryption.Psk("id1".encodeToByteString(), realPskKey),
                )
                assertFailsWith<IllegalStateException> {
                    JsonWebEncryption.decryptRaw(
                        pskJwe,
                        key,
                        psk = JsonWebEncryption.Psk("id1".encodeToByteString(), wrongPskKey),
                    )
                }
            } finally {
                realPskKey.close()
                wrongPskKey.close()
            }
        } finally {
            priv.close()
        }
    }

    @Test
    fun testCritAndDecompressionAndPskInputValidation() = runTest {
        val priv = Crypto.createEcPrivateKey(EcCurve.P256)
        val key = AsymmetricKey.anonymous(priv, Algorithm.ECDH_P256)
        val pskKey = SecretKey(ByteArray(32) { 5 })
        val psk = JsonWebEncryption.Psk("psk-1".encodeToByteString(), pskKey)

        try {
            // Empty PSK / pskId rejected in both JsonWebEncryption.Psk and Hpke directly
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.Psk(ByteString(), pskKey)
            }
            assertFailsWith<IllegalArgumentException> {
                SecretKey(ByteArray(0)).use { emptyKey ->
                    JsonWebEncryption.Psk("id".encodeToByteString(), emptyKey)
                }
            }
            assertFailsWith<IllegalArgumentException> {
                Hpke.getEncrypter(
                    cipherSuite = Hpke.CipherSuite.DHKEM_P256_HKDF_SHA256_HKDF_SHA256_AES_128_GCM,
                    receiverPublicKey = priv.publicKey,
                    info = ByteString(),
                    psk = byteArrayOf(),
                    pskId = "id".encodeToByteString(),
                )
            }
            assertFailsWith<IllegalArgumentException> {
                Hpke.getEncrypter(
                    cipherSuite = Hpke.CipherSuite.DHKEM_P256_HKDF_SHA256_HKDF_SHA256_AES_128_GCM,
                    receiverPublicKey = priv.publicKey,
                    info = ByteString(),
                    psk = ByteArray(32) { 1 },
                    pskId = ByteString(),
                )
            }

            // crit=["psk_id"] accepted on HPKE Integrated mode_psk; crit=["ek","psk_id"] accepted on HPKE-KE mode_psk
            val intCritPsk = JsonWebEncryption.encryptHpke(
                plaintext = "crit-int".encodeToByteString(),
                recipientPublicKey = priv.publicKey,
                alg = Algorithm.HPKE_0,
                psk = psk,
                protectedHeaderAdditionalClaims = buildJsonObject {
                    putJsonArray("crit") { add("psk_id") }
                },
            )
            assertEquals(
                "crit-int",
                JsonWebEncryption.decryptRaw(intCritPsk, key, psk = psk).plaintext.decodeToString()
            )

            val keCrit = JsonWebEncryption.encryptHpke(
                plaintext = "crit-ke".encodeToByteString(),
                recipientPublicKey = priv.publicKey,
                alg = Algorithm.HPKE_0_KE,
                encAlg = Algorithm.A128GCM,
                psk = psk,
                protectedHeaderAdditionalClaims = buildJsonObject {
                    putJsonArray("crit") {
                        add("ek")
                        add("psk_id")
                    }
                },
            )
            assertEquals(
                "crit-ke",
                JsonWebEncryption.decryptRaw(keCrit, key, psk = psk).plaintext.decodeToString()
            )

            // Unsupported crit extension rejected
            val badCrit = JsonWebEncryption.encryptHpke(
                plaintext = "x".encodeToByteString(),
                recipientPublicKey = priv.publicKey,
                alg = Algorithm.HPKE_0,
                protectedHeaderAdditionalClaims = buildJsonObject {
                    putJsonArray("crit") { add("urn:example:unsupported") }
                    put("urn:example:unsupported", true)
                },
            )
            assertFailsWith<IllegalArgumentException> { JsonWebEncryption.decryptRaw(badCrit, key) }

            // crit=["ek"] rejected on ECDH-ES
            val ecdhCritEk = JsonWebEncryption.encryptFlattenedJson(
                plaintext = "x".encodeToByteString(),
                recipientPublicKey = priv.publicKey,
                alg = Algorithm.ECDH_ES,
                encAlg = Algorithm.A128GCM,
                protectedHeaderAdditionalClaims = buildJsonObject {
                    putJsonArray("crit") { add("ek") }
                    put("ek", "AAAA")
                },
            )
            assertFailsWith<IllegalArgumentException> { JsonWebEncryption.decryptJson(ecdhCritEk, key) }

            // Decompression bomb limits enforced across Compact, Flattened JSON, and General JSON
            val bigPayload = "A".repeat(4096).encodeToByteString()
            val compCompact = JsonWebEncryption.encryptHpke(
                plaintext = bigPayload,
                recipientPublicKey = priv.publicKey,
                alg = Algorithm.HPKE_0,
                compressionLevel = 9,
            )
            val compFlat = JsonWebEncryption.encryptFlattenedJson(
                plaintext = bigPayload,
                recipientPublicKey = priv.publicKey,
                alg = Algorithm.HPKE_0_KE,
                encAlg = Algorithm.A128GCM,
                compressionLevel = 9,
            )
            val compGeneral = JsonWebEncryption.encryptGeneralJson(
                plaintext = bigPayload,
                encAlg = Algorithm.A128GCM,
                recipients = listOf(
                    JsonWebEncryption.Recipient(Algorithm.HPKE_0_KE, priv.publicKey),
                    JsonWebEncryption.Recipient(Algorithm.HPKE_7_KE, priv.publicKey),
                ),
                compressionLevel = 9,
            )
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decryptRaw(compCompact, key, maxDecompressedSize = 1024)
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decryptRaw(compCompact, key, maxDecompressedSize = 0)
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decryptJson(compFlat, key, maxDecompressedSize = 1024)
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decryptJson(compGeneral, key, maxDecompressedSize = 1024)
            }

            // Encrypt header collision guards (including always-forbidden zip / psk_id / apu / apv)
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.encryptHpke(
                    plaintext = "x".encodeToByteString(),
                    recipientPublicKey = priv.publicKey,
                    alg = Algorithm.HPKE_0,
                    protectedHeaderAdditionalClaims = buildJsonObject { put("enc", "A128GCM") },
                )
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.encryptHpke(
                    plaintext = "x".encodeToByteString(),
                    recipientPublicKey = priv.publicKey,
                    alg = Algorithm.HPKE_0,
                    protectedHeaderAdditionalClaims = buildJsonObject { put("zip", "DEF") },
                )
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.encryptHpke(
                    plaintext = "x".encodeToByteString(),
                    recipientPublicKey = priv.publicKey,
                    alg = Algorithm.HPKE_0,
                    protectedHeaderAdditionalClaims = buildJsonObject { put("psk_id", "YWJj") },
                )
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.encryptFlattenedJson(
                    plaintext = "x".encodeToByteString(),
                    recipientPublicKey = priv.publicKey,
                    alg = Algorithm.ECDH_ES,
                    encAlg = Algorithm.A128GCM,
                    protectedHeaderAdditionalClaims = buildJsonObject { put("apv", "YWJj") },
                )
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.encryptHpke(
                    plaintext = "x".encodeToByteString(),
                    recipientPublicKey = priv.publicKey,
                    alg = Algorithm.HPKE_0,
                    encAlg = Algorithm.A128GCM,
                )
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.encryptHpke(
                    plaintext = "x".encodeToByteString(),
                    recipientPublicKey = priv.publicKey,
                    alg = Algorithm.HPKE_0_KE,
                    encAlg = null,
                )
            }

            // Prepare a valid mode_psk JWE before closing pskKey so we can test destroyed PSK on decrypt too
            val pskJweForDestroyedTest = JsonWebEncryption.encryptHpke(
                plaintext = "x".encodeToByteString(),
                recipientPublicKey = priv.publicKey,
                alg = Algorithm.HPKE_0,
                psk = psk,
            )
            pskKey.close()

            // Destroyed PSK SecretKey rejected on encrypt and decrypt (fixed psk & pskResolver)
            assertFailsWith<IllegalStateException> {
                JsonWebEncryption.encryptHpke(
                    plaintext = "x".encodeToByteString(),
                    recipientPublicKey = priv.publicKey,
                    alg = Algorithm.HPKE_0,
                    psk = psk,
                )
            }
            assertFailsWith<IllegalStateException> {
                JsonWebEncryption.decryptRaw(pskJweForDestroyedTest, key, psk = psk)
            }
            assertFailsWith<IllegalStateException> {
                JsonWebEncryption.decryptRaw(pskJweForDestroyedTest, key, pskResolver = { pskKey })
            }
        } finally {
            pskKey.close()
            priv.close()
        }
    }

    @Test
    fun testHpkeApvInjectionAndMalformedApvRejected() = runTest {
        val priv = Crypto.createEcPrivateKey(EcCurve.P256)
        val key = AsymmetricKey.anonymous(priv, Algorithm.ECDH_P256)
        val expectedApv = "verifier-nonce-123".encodeToByteString()
        val payload = "hello".encodeToByteString()

        try {
            // 1. Unprotected 'apv' injection on HPKE Integrated Flattened JSON rejected
            val intCompact = JsonWebEncryption.encryptHpke(
                plaintext = payload,
                recipientPublicKey = priv.publicKey,
                alg = Algorithm.HPKE_0,
            )
            val intParts = intCompact.split(".")
            val injectedUnprotFlat = """
                {
                  "protected": "${intParts[0]}",
                  "unprotected": {"apv": "${expectedApv.toBase64Url()}"},
                  "encrypted_key": "${intParts[1]}",
                  "ciphertext": "${intParts[3]}"
                }
            """.trimIndent()
            val injectedRcptFlat = """
                {
                  "protected": "${intParts[0]}",
                  "header": {"apv": "${expectedApv.toBase64Url()}"},
                  "encrypted_key": "${intParts[1]}",
                  "ciphertext": "${intParts[3]}"
                }
            """.trimIndent()
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decryptJson(
                    injectedUnprotFlat,
                    key,
                    expectedApv = expectedApv,
                    requireApv = true,
                )
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decryptJson(
                    injectedRcptFlat,
                    key,
                    expectedApv = expectedApv,
                    requireApv = true,
                )
            }

            // 2. Unprotected 'apv' injection on General JSON (both shared unprotected & per-recipient header)
            val general = JsonWebEncryption.encryptGeneralJson(
                plaintext = payload,
                encAlg = Algorithm.A128GCM,
                recipients = listOf(
                    JsonWebEncryption.Recipient(Algorithm.HPKE_0_KE, priv.publicKey),
                    JsonWebEncryption.Recipient(Algorithm.HPKE_7_KE, priv.publicKey),
                ),
            )
            val generalWithUnprotApv = buildJsonObject {
                general.forEach { (k, v) -> put(k, v) }
                put("unprotected", buildJsonObject { put("apv", expectedApv.toBase64Url()) })
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decryptJson(
                    generalWithUnprotApv,
                    key,
                    expectedApv = expectedApv,
                    requireApv = true,
                )
            }
            val generalWithRcptApv = buildJsonObject {
                general.forEach { (k, v) ->
                    if (k != "recipients") put(k, v)
                }
                put("recipients", buildJsonArray {
                    general["recipients"]!!.jsonArray.forEach { entry ->
                        val obj = entry.jsonObject
                        val hdr = obj["header"]!!.jsonObject
                        add(buildJsonObject {
                            put("header", buildJsonObject {
                                hdr.forEach { (hk, hv) -> put(hk, hv) }
                                put("apv", expectedApv.toBase64Url())
                            })
                            put("encrypted_key", obj["encrypted_key"]!!)
                        })
                    }
                })
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decryptJson(
                    generalWithRcptApv,
                    key,
                    expectedApv = expectedApv,
                    requireApv = true,
                )
            }

            // 3. Malformed 'apv' in protected header (null, integer, invalid base64url) rejected
            // even when expectedApv == null and requireApv == true
            val nullApvJwe = JsonWebEncryption.encryptHpke(
                plaintext = payload,
                recipientPublicKey = priv.publicKey,
                alg = Algorithm.HPKE_0,
                protectedHeaderAdditionalClaims = buildJsonObject { put("apv", null as String?) },
            )
            val intApvJwe = JsonWebEncryption.encryptHpke(
                plaintext = payload,
                recipientPublicKey = priv.publicKey,
                alg = Algorithm.HPKE_0,
                protectedHeaderAdditionalClaims = buildJsonObject { put("apv", 123) },
            )
            val badB64ApvKeJwe = JsonWebEncryption.encryptHpke(
                plaintext = payload,
                recipientPublicKey = priv.publicKey,
                alg = Algorithm.HPKE_0_KE,
                encAlg = Algorithm.A128GCM,
                protectedHeaderAdditionalClaims = buildJsonObject { put("apv", "not=valid=b64!") },
            )
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decryptRaw(nullApvJwe, key, expectedApv = null, requireApv = true)
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decryptRaw(intApvJwe, key, expectedApv = null, requireApv = true)
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decryptRaw(badB64ApvKeJwe, key, expectedApv = null, requireApv = true)
            }
        } finally {
            priv.close()
        }
    }

    @Test
    fun testMultiRecipientDirAlgRejected() = runTest {
        val priv = Crypto.createEcPrivateKey(EcCurve.P256)
        val key = AsymmetricKey.anonymous(priv, Algorithm.ECDH_P256)
        try {
            val general = JsonWebEncryption.encryptGeneralJson(
                plaintext = "hello".encodeToByteString(),
                encAlg = Algorithm.A128GCM,
                recipients = listOf(JsonWebEncryption.Recipient(Algorithm.HPKE_0_KE, priv.publicKey)),
            )
            val withDirRecipient = buildJsonObject {
                general.forEach { (k, v) -> if (k != "recipients") put(k, v) }
                put("recipients", buildJsonArray {
                    add(buildJsonObject {
                        put("header", buildJsonObject { put("alg", "dir") })
                    })
                    general["recipients"]!!.jsonArray.forEach { add(it) }
                })
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decryptJson(Json.encodeToString(withDirRecipient), key)
            }
        } finally {
            priv.close()
        }
    }

    @Test
    fun testMultiRecipientInconsistentPlaintextRejected() = runTest {
        // Construct a real AES-128-GCM invisible salamander (two distinct CEKs validly decrypting
        // the exact same (iv, ciphertext, tag, aad) to two different plaintexts) wrapped for two
        // HPKE-KE recipients, and verify decryptJson rejects with IllegalStateException.
        val alicePriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val bobPriv = Crypto.createEcPrivateKey(EcCurve.P384)
        val aliceKey = AsymmetricKey.anonymous(alicePriv, Algorithm.ECDH_P256)
        val bobKey = AsymmetricKey.anonymous(bobPriv, Algorithm.ECDH_P384)

        val cek1Bytes = ByteArray(16) { (it + 1).toByte() }
        val cek2Bytes = ByteArray(16) { (it + 0x51).toByte() }
        val iv = ByteString(ByteArray(12) { (it + 7).toByte() })
        val protectedHeader = buildJsonObject { put("enc", "A128GCM") }
        val protectedB64 = Json.encodeToString(protectedHeader).encodeToByteString().toBase64Url()
        val jweAad = protectedB64.encodeToByteString()

        try {
            val (ciphertext, tag) = SecretKey(cek1Bytes).use { k1 ->
                SecretKey(cek2Bytes).use { k2 ->
                    val h1 = aesEcbZeroBlock(k1)
                    val h2 = aesEcbZeroBlock(k2)
                    val h1Sq = gf128Mul(h1, h1)
                    val h2Sq = gf128Mul(h2, h2)
                    val deltaH2 = xorBytes(h1Sq, h2Sq)

                    // Recover AES-CTR keystream blocks S0 || S1 for each key by encrypting 32 zero bytes
                    val zero32 = ByteString(ByteArray(32))
                    val ks1 = Crypto.encrypt(Algorithm.A128GCM, k1, iv, zero32, jweAad).substring(0, 32).toByteArray()
                    val ks2 = Crypto.encrypt(Algorithm.A128GCM, k2, iv, zero32, jweAad).substring(0, 32).toByteArray()

                    val c0 = ByteArray(16) { 0x42 }
                    val cWithZeroC1 = c0 + ByteArray(16)
                    val ctTag1Zero = Crypto.encrypt(Algorithm.A128GCM, k1, iv, ByteString(xorBytes(cWithZeroC1, ks1)), jweAad)
                    val ctTag2Zero = Crypto.encrypt(Algorithm.A128GCM, k2, iv, ByteString(xorBytes(cWithZeroC1, ks2)), jweAad)
                    val t1Zero = ctTag1Zero.substring(32, 48).toByteArray()
                    val t2Zero = ctTag2Zero.substring(32, 48).toByteArray()

                    // Solve C1 * (H1^2 + H2^2) = T1(C0||0) + T2(C0||0) in GF(2^128)
                    val c1 = gf128Mul(xorBytes(t1Zero, t2Zero), gf128Inv(deltaH2))
                    val forgedCt = c0 + c1
                    val out1 = Crypto.encrypt(Algorithm.A128GCM, k1, iv, ByteString(xorBytes(forgedCt, ks1)), jweAad)
                    val out2 = Crypto.encrypt(Algorithm.A128GCM, k2, iv, ByteString(xorBytes(forgedCt, ks2)), jweAad)
                    val forgedTag1 = out1.substring(32, 48).toByteArray()
                    val forgedTag2 = out2.substring(32, 48).toByteArray()
                    assertContentEquals(forgedTag1, forgedTag2, "GCM collision tag must match under both CEKs")
                    Pair(ByteString(forgedCt), ByteString(forgedTag1))
                }
            }

            // Wrap cek1 for Alice (HPKE-0-KE) and cek2 for Bob (HPKE-1-KE)
            val rcptInfo = JsonWebEncryption.buildRecipientStructure(Algorithm.A128GCM)
            val (ekAlice, encCekAlice) = Hpke.getEncrypter(
                cipherSuite = Algorithm.HPKE_0_KE.hpkeCipherSuite!!,
                receiverPublicKey = alicePriv.publicKey,
                info = rcptInfo,
            ).use { enc -> Pair(enc.encapsulatedKey, ByteString(enc.encryptBytes(cek1Bytes, byteArrayOf()))) }
            val (ekBob, encCekBob) = Hpke.getEncrypter(
                cipherSuite = Algorithm.HPKE_1_KE.hpkeCipherSuite!!,
                receiverPublicKey = bobPriv.publicKey,
                info = rcptInfo,
            ).use { enc -> Pair(enc.encapsulatedKey, ByteString(enc.encryptBytes(cek2Bytes, byteArrayOf()))) }

            val salamanderJwe = buildJsonObject {
                put("protected", protectedB64)
                put("iv", iv.toBase64Url())
                put("ciphertext", ciphertext.toBase64Url())
                put("tag", tag.toBase64Url())
                put("recipients", buildJsonArray {
                    add(buildJsonObject {
                        put("header", buildJsonObject {
                            put("alg", "HPKE-0-KE")
                            put("ek", ekAlice.toBase64Url())
                        })
                        put("encrypted_key", encCekAlice.toBase64Url())
                    })
                    add(buildJsonObject {
                        put("header", buildJsonObject {
                            put("alg", "HPKE-1-KE")
                            put("ek", ekBob.toBase64Url())
                        })
                        put("encrypted_key", encCekBob.toBase64Url())
                    })
                })
            }

            // Sanity: each key alone succeeds and yields a different plaintext
            val alicePt = JsonWebEncryption.decryptJson(salamanderJwe, aliceKey).plaintext
            val bobPt = JsonWebEncryption.decryptJson(salamanderJwe, bobKey).plaintext
            assertNotEquals(alicePt, bobPt)

            // Together, decryptJson MUST reject the inconsistent multi-recipient JWE
            assertFailsWith<IllegalStateException> {
                JsonWebEncryption.decryptJson(salamanderJwe, listOf(aliceKey, bobKey))
            }
        } finally {
            cek1Bytes.secureZero()
            cek2Bytes.secureZero()
            alicePriv.close()
            bobPriv.close()
        }
    }

    private suspend fun aesEcbZeroBlock(key: SecretKey): ByteArray =
        Crypto.encrypt(
            algorithm = Algorithm.A128CBC,
            key = key,
            nonce = ByteString(ByteArray(16)),
            messagePlaintext = ByteString(ByteArray(16)),
            aad = null,
        ).substring(0, 16).toByteArray()

    private fun xorBytes(a: ByteArray, b: ByteArray): ByteArray =
        ByteArray(a.size) { i -> (a[i].toInt() xor b[i].toInt()).toByte() }

    private fun gf128Mul(x: ByteArray, y: ByteArray): ByteArray {
        val z = ByteArray(16)
        val v = y.copyOf()
        for (i in 0 until 128) {
            if ((x[i / 8].toInt() and (0x80 ushr (i % 8))) != 0) {
                for (j in 0 until 16) {
                    z[j] = (z[j].toInt() xor v[j].toInt()).toByte()
                }
            }
            val lsb = (v[15].toInt() and 1) != 0
            for (j in 15 downTo 1) {
                v[j] = (((v[j].toInt() and 0xFF) ushr 1) or ((v[j - 1].toInt() and 1) shl 7)).toByte()
            }
            v[0] = ((v[0].toInt() and 0xFF) ushr 1).toByte()
            if (lsb) {
                v[0] = (v[0].toInt() xor 0xE1).toByte()
            }
        }
        return z
    }

    private fun gf128Inv(a: ByteArray): ByteArray {
        var sq = a.copyOf()
        var res = ByteArray(16).also { it[0] = 0x80.toByte() } // 1 in GCM bit order
        repeat(127) {
            sq = gf128Mul(sq, sq)
            res = gf128Mul(res, sq)
        }
        return res
    }
}
