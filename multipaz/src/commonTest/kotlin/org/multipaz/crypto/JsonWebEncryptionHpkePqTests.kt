package org.multipaz.crypto

import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.multipaz.securearea.KeyLockedException
import org.multipaz.securearea.KeyUnlockData
import org.multipaz.securearea.KeyUnlockDataProvider
import org.multipaz.securearea.SecureArea
import org.multipaz.securearea.software.SoftwareCreateKeySettings
import org.multipaz.securearea.software.SoftwareKeyUnlockData
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.prompt.Reason
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.testUtilSetupCryptoProvider
import org.multipaz.util.toBase64Url
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class JsonWebEncryptionHpkePqTests {
    @BeforeTest
    fun setup() = testUtilSetupCryptoProvider()

    private data class PqAppendixAVector(
        val alg: Algorithm,
        val jwkJson: String,
        val flattenedJson: String,
        val compact: String,
    )

    // Official plaintext and AAD from draft-ietf-jose-hpke-pq-pqt-02 Appendix A
    // (https://github.com/panva/draft-jose-hpke-pq-pqt)
    private val expectedAppendixAPlaintext =
        "You can trust us to stick with you through thick and thin\u2013to the bitter end. " +
            "And you can trust us to keep any secret of yours\u2013closer than you keep it yourself. " +
            "But you cannot trust us to let you face trouble alone, and go off without a word. " +
            "We are your friends, Frodo."
    private val expectedAppendixAAad = "The Fellowship of the Ring".encodeToByteString()

    private val pqAppendixAVectors: List<PqAppendixAVector> = listOf(
        // HPKE-8
        PqAppendixAVector(
            alg = Algorithm.HPKE_8,
            jwkJson = "{\"kty\":\"AKP\",\"alg\":\"HPKE-8\",\"kid\":\"DmOWQi-VwrjZWjO6mQQWdv3CJ_v9k_PH3vS7S0xoah8\",\"pub\":\"6XR" +
                "nIatC1KtI7DZlj8ISDxZvtsFeBOPKQETMRRYb45dR0kw6TDSb8UMXHHWhUBdbEBof5gvIJacZG4exGku4JsysQcc9A" +
                "VR6Ydih7kaPNQgCiiKw9QACNCMWx2p171RVCpGSFoOwaejNGZeNJKS4jqulOWFQHGtbWhl64HZzlkZMxhqdA-EecEO" +
                "LhzCkbCMMtXxb-cxUVkOxQpKkO5ofmEaKH7tjyNZyVsxqgUZFn6K8jOq9g6GCOEG4awGB6AZC72yNXLDBnVCy_7OMn" +
                "2bAeos8AvhHkbsL0hsFFjsnWcG_IYvNPzUAcyGZlpsqjXJIh4AUxTi6iFeJFOE08nNM3KQEYlxkMAulVas2E4KU_TG" +
                "eoEJeZjA5TPWVAQiPFFQ4nNRh1kotf4OHtHQVpaMzAypItIXAU8LI_gl4rdFKTfYu18MKnygjEnO9Z7e2cYwj_hqx-" +
                "AQdA6ulQBcNR4DFSCOTLnMB22GMXGVOMDCmiaxZvchp9iEKNJG4TkZQmoKwR9pbEbahmsm1WvUbR6kEqNYOE0MMsRW" +
                "NM3RBNltm0Iqo8RKMlpRq5RceWRRdjRkKdChyhuJ2ebBI05iRsuE6AwWEbCV6dQqNZ0gqdeU5imECjFWLNqYvs0Bax" +
                "DgmoSdg4rFlq3UrZ3gLD4UTT4kM97HO5iedxoox__octTEEImMTf8uJI2M0nKTIpbWBHlofTfulcqVXjFYpr9GvuKM" +
                "_mElaoJwn3MQYrFNLcwY-fzy9fqvGFtF-62fHcpcL7SVUu9KW7igiAHQfwXmCnMQzsxwLowVk8mFjDYgV2iIoNIeuw" +
                "Zdc8-I0A1CLiqOQNwCLObgSMVeo-WUvzmocsFOUtSUS1chNNwpjMCGKuHxOYOcvKLxH7mvPp6czIovPsqQUZdloA5W" +
                "qt8U1sDRZfrhRlUi4IVoTmevBpaEYK_Jze3cIMOkRKdO5Y1tB4TIcAHE8oNUarUEYx1YDUinIolRBBDyBAmR7rbV4i" +
                "GenGHwgeTIZ0cpppFEDbkAX4AaG4YKGdGWrgWhhiDoPX2mda_BLOSilnlhmM2BhqGZBkKK2E1B5fgER-_AMYeVl9HE" +
                "oKCFHm6KApgnLVnYMQjEv7kC6tsqxs-pOcnSs2EpGKMMk4gdIlcFNxsVU6sXINHADvNmtNyQgjRFKhmNPtYchXHWz_" +
                "tgccWNkm1DD6qMATOoZcscAu8BBpKUwUIkIUICwKpay5KUsFjKpC9HPqSONVMVu7GYysVC8UDTMetWoXlSiDetoiol" +
                "wFGGpIscf1ic_rUhbD3pyxVI8DqCsdFg2NcSvIJRoJBO12KHKRIYnc8ObgCzJBULNZ1Rmc5tCbmcW_mmhg0OiA7EJj" +
                "wi_eoY82_g0eiyAr0K4DmBy8yqWDZV45KfAnYQBQZvK8zlj0npGqVWusxzP1mw_Dbhnp-Z6SyIrHNI9unG7DbeDhcn" +
                "BD2QBp2t6cNgvUoCLzPReQPYy_bwVEwcrPSO4SjUG8mhuybiU5NWdgIRD95gD1ApNRoZeJIhfP7yM1vt1ZCxfV0xEv" +
                "USb25DOebimyplEvv7nxam2hbnlRQme00B5wPt9pETxPSQE4ZUd6u60U9e6F3C-Fqjwfg_xYMk3oOcZQ-P5NrsNxK3" +
                "ho7xmtpSKVahpf_2P_o2Vz8YFc7t2S7jAx9bRLQQpbA\",\"priv\":\"c1il1CJwUdajeAm8PMZMq4mw2PH9Z2vThLkHU" +
                "2MQ10A\"}",
            flattenedJson = "{\"protected\":\"eyJhbGciOiJIUEtFLTgiLCJraWQiOiJEbU9XUWktVndyalpXak82bVFRV2R2M0NKX3Y5a19QSDN2" +
                "UzdTMHhvYWg4In0\",\"aad\":\"VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc\",\"encrypted_key\":\"zRayDf-tglGK" +
                "_UsfOjbbVDf_GPQKpRLNx-pusFTw6REZlhoXc8INMxK5ETEdsx-0MTVa_8AIou9zUiaHPw-Iv1nk7X0rdIFYjKOTnj" +
                "RUy_DuRIRab_o1qSZ5-x6sBn8McfjuKMvcJbwU2uqW9NJyQtK_2yNmVvrYiPEhnuO73O_BSv_GSBSoHgFWEpbb5FeH" +
                "7ujs7Pq0bV_pdI3XnabhvIPVTmnrkzP2J4vcYt00B-wxAxiLUc9zaitKnkn_ofTtOp1lUUeuUzKDPYuo4x-GRZsG_g" +
                "f2Ez8FFE0RIJq6AmYr3DKtSziHFqeim8uVI8_mtE0wIj6BM6eYYL7c79MNoDlop5P3QI3-PrZ7HrqULs1U6W7UDSco" +
                "wuP80jJQjawMUd1itDjlB1BkwVH2u0BwoHWzA4NxdgsusIbDDmH1f-k8Y5t47tb3B1FeBYK0G5MbXQmc-h53dACqTq" +
                "d8nJq7jQNfzmELY7aWmT_Z72KGyfwUY731JCeODbDIW37g0mdOR7ZcFgHm_Usj02Pj2J_Fsw2N3vkb_IEWi8abtP7N" +
                "TaB6mYmI-aNGqDEfXRVI5K7ReLaHOqWxtPkkfysYbeUDZncwkt16rFa0FzeL40sfv7yr0J8Ks-HXPItnfmha_FDB4M" +
                "uSlxmH8fADldjXNozWwB8HWSCEp111sdh_cP44rRNxPZbsS7UWyTldMixcjKNncA1dNhafJ5qXjq32NUiN8R2BPkWC" +
                "BzKMfaKN7bujZphGIRZekETFSx2Cp9mO6hG-CqV2dsu9I_MDHgiWEV8GwFC4HyILVJRc9qysutXw0b2UupEos9BzuU" +
                "aoYTvGHwpNWzB77-vON3w_FV94KrwQbiki9_vbVtct5ODB9Kf8KCHv5DPwYGi7e41zKoS1Rm2Nczt56SC_RqKn9nFR" +
                "8yfH7bEhvnsQHi_qXHWOFWN7f72H9Cb1ascZo6XTYaVUCi_RiRS8wgLG0LvOyCfpzgVNpbFhPGBbTZceZW6eSGNGK-" +
                "RQ0zb5sJFZSuM9P2cK23dnogEGTPRLp9DWs3NUBW0Z1yVQw1v9gukwcM0xYlo-zfQbwWzHIdzJboQR-DqeOllx_Jjh" +
                "1tZPC_nRBdu4DPX5KP6JDsIrv7hw6YQ5ocQwQMdcoGcFWsrKEOk2ei5HBjbfJQngzKT89TpNaBH_wXpZqUL25bltMM" +
                "48JG6rTiG96eSF24BDONDAUDgrzPBoT_ipdN3Tie0hQHxTsT4cZP9o0PeEYgu0CGPUG0wcirNh1hnhf-PTEAgfCoTy" +
                "qOJ_iVj_HZO748slRlMJ4P-Ij4qah8aYhAWJYSdzfBCkMPXX-bzw4ovKuCbFlOwT3I_tj0lggb-vVqSzv5nkHyqjvz" +
                "GTmEK1Tq_Wy6uxyD4gUBPKkNoPMvA6SeghLYy3c8XF80XxStZX5OAQV36AavxZrGyX3gMS024KX-wbNytokZbocP4E" +
                "OLumsml35g9ePuXmJjEweCm-D5fqMe_uaLaRP9RveNyNsCd3arMLkn5PSpRTuTsMOhLm45olI85aNT9TrL1oMw\",\"c" +
                "iphertext\":\"Kqt2-MjNX9R4OmghbRcEPdzNJvCyvAUbezJcRvKnbzWqu3JsfGkO54gurgSvQcQhAnTWLfJbDJvFJW" +
                "zqCkXoqgYtgsvrnxFNqJ_j7194RxeH39eXb0MoVkTgPRQO1gmbtr9VPTrkPXlGCWZjrdVGEUZ5qJZvZfHIYyo2_egO" +
                "P5CuMzbZuNQtjxeTdagfBqAymYpk5O8VqubF160UrVDZnDfm3ndEGH4oFZwPVtPH2IaYcubiTm100oxPdTTKZX1Pei" +
                "eRG5RodWY6rMsrA0_dMbXrTDg3spqXloEySB5i9w9ChHZ4s1UHzihtusJvw4qI1kQSZZc6RxELIzED3s5OHhpuzKTr" +
                "l-3vVwlf9Ily74215pZwdJW7CVWTL-Xe9fhxEA\"}",
            compact = "eyJhbGciOiJIUEtFLTgiLCJraWQiOiJEbU9XUWktVndyalpXak82bVFRV2R2M0NKX3Y5a19QSDN2UzdTMHhvYWg4In" +
                "0.Uo7Qjidw_FqP-aE7NqWF7tvz_EHaMj2ebRvHtpRFqXZ_cXQG6dZVXDuzdONeZpgvmjox7zdKBUDG81XxTHkWbtEf" +
                "HKwA4ByheUzpBiGde_MAyCVaLS0C7tYU1tHSbDIOR3RkWHrsq2O62R4saXt12mUUyvdZnd97cm3wEb7PbC06_b3OCl" +
                "0Q2MRC2UPVcGU-yXfldWZKZmotQDQbzoys6Zs2R_TDr7WtilKpN9F6SXt2DMnM6n9zw8ggtUUtg37grjY_Qfo8NPlB" +
                "TPcWntQuysl8xt2uls4pe5KUfc3mciSIPLxGQA9AfqHGTrIBeXE51n6WQc0gp8RpAgyeGpHUSx6-e2TQscn1_TgLBr" +
                "WSSOUcR6SOd3i9rcWSo3FOmJc6GcCGCvB-tYqSu2ULUIgBXLlM2O8OZXIMHx28m_f--dNZH7YVdxZbIe69RLkYCxoZ" +
                "lolh2iTfJYvPkBJT9hSbAw0jPh49jDaGJsBGCORk8DBi2Ah1_zJgx3otXr5t3sHgmo-diltyQ_IESRR3FzwB3HdLeO" +
                "_HnAmnKnpABKWzvauVEYoNHKMWG7uSZMLYaoheuW_Gw6wzqETRR-hgYR2K9YVlKmRGewZ-juYE1zpxKk-X7iAPS0q-" +
                "DTXIyqsr_4gXulomCy1pzHCdwkc4Ys_jvCUC5MweojTzQTdIomo_JcCVQ6eOIPqopIsonKWKT4lSJ6keswboCStOEl" +
                "VdqGtig_WXx-N4AjeZLvnTKPaC0c3zjlVf5Dos-hx_-EjBfvtXDEQUlI28dxr5CnL21MZ_QXcJy8-sbC4aZjczt8LV" +
                "_mBJJwm8Y5qfjA45_s_oE7IHcGn47YTb92JfjUv2GD9RnFKLYZyoyULp5ypgxZ0LpgHENksobFjrsQetZ9D9UV8Irq" +
                "_dJ0igW_a5AOkCx4oUT2XMCjhM3Tkt6jUJCU86whvk3Ux6zA86UEiPuU6aee2A7tRU9EdRT4TGv5Aofe5XhFtngXP0" +
                "QV-7xZ35Uk6sOxNsgagaNw_wqKUoIazXxOb5BEHdb5VFTqoBAXAvyi4Kga-caLuWAkCHDViDDKImP8Orm57_BaxGEj" +
                "wmlsggLAxXrsx7Seg5qRe_YjKCQcHjtjOtgXsp485CemZjz08CzEloO29eGMVAlUVUlOLi0YnqY_gfyhF0r8SI04_h" +
                "C3U9nSGsjz4IPfGjlTgR0hcm3BH-72yangLnEYHFgrPQMosxDzkbp8xEWFntXwAdbbmNkNPvSpT69zZ1Af_7rrmdXX" +
                "vVAghL5QlA8u8G3ceurO9NNwfHdr6T2FdclLq_tmGlo_Q5_5hzX_f4kMmt9-xLfmJduoK44-sZ4YC8jq_OdJNgs2FE" +
                "7fR2h0fqQI6PpVyYBU8Sg2LkkPYa6sTg57oekqLgUS6ZPNFmV0PcBt1i2JEGwpxC78EQYNKU9ZdggpnHgpE6aSgBtB" +
                "-P4Tr5p8gMhF8E53UVNHRPXWOjfChtA-CVpi8p6qE5_a4MPedjf0GkcutKIQ9WNL2zhrYo7DvlylBcX0YQUcqltcKS" +
                "S6jaS9FeNQ..k8no633YrPgoESVevhyqn8Q0lihzU9hyVR-uzYzPDXwxLcxEK0pt-if1bKq8IoJyZWB84Iry5efVn6" +
                "mSFlz9CpbOKNwX6mZAFjM2gsEa6GXXHFt1JF-tMmQK1T44WRpH7HwZ29d4nrQgTiQ5sjDgc_Is9ZhZ4NOYpVo5sEcb" +
                "bx-uJu-0u9cXgoEAXk68BlBQ6YCDQwoRgJzCLz8q2jyrc5RIzJbVZb57MJfAW5_CJoaWqcqgSj893NXN6-Qgr7KZQ2" +
                "U2Rm9gx8kyD2A6PrgS_jDvArJHRtFhC7c9ax8btYkcrbmRfWG5UxVOjue_BOh-xvkpWQnJXjHOJbPMAgCaZCQ3kVbG" +
                "_zfhtID1nlQWnFZQA3jG16jAtIGMLb8Qgjn-cw.",
        ),
        // HPKE-8-KE
        PqAppendixAVector(
            alg = Algorithm.HPKE_8_KE,
            jwkJson = "{\"kty\":\"AKP\",\"alg\":\"HPKE-8-KE\",\"kid\":\"clBPky-tElQGRa8AQ1MYfMPvfqmhOs_5lIejOuqAdps\",\"pub\":\"" +
                "pxQRXrRJLke8BMBXa1FT74gM9fq71fEwRPRndVsmsYAMU6llEnJaeKAagjxk44yl9Psn7YBn3tVXXLVrqIxyWhGsP2" +
                "pmH4Y2eogBaRMGBfQy-TM_RzdFE-hKLHqHPmqP_PZES2s6O9tBkvk7D6fKZKiBDSKrvWgrKCIo1DccgfHEayxCtex1" +
                "w1ZjVweIZWtVA3V_JdijzobGiSU0dzqyjVBBCQVcWiSFLLuX6rFtiPpsa3SlavpKHaRTIZx_5ocCO1LBAKq4jwew4j" +
                "xnhRujX4VcaOE2MQQ3FUmT6UgMpWSfymJNBOqwN3uU3EO_ktgMPwdfrRVihSgirkiV7BhSW9uN95OTigiJIiedxPV6" +
                "asK27cCcPhN0lJQOynlah8BjySYKwdMRHyxVVhGDmnJ36veTEDoboBhq5iAkcqwed7O-KwC09XcVciegq-tYI2NWMO" +
                "kBdXE_W2qvvPIkJpOYtKAztpUcxhBBPitRGQcdz-wD4nik2DFk82sfDNpC_lV_XWYR3KVwiBix2tCB3tw-j9loE3Aa" +
                "xGefsyl0PPQsFGu2i5qutBlUclRUhMUkiGcyEnx5S0xNYzyuM-lAa3WpNzlEc_SoqmKvobZp0pi-ExYnpIQJ7nPJFN" +
                "XJ9ig3kvpNCxnKlEwsP5w91SbOcLOBQ5dIq-moh4kK9ZCry_JkAmmAxhu9kGCughacCPaUqgZrigO9bQHHw0giX2EB" +
                "5hA-r6VxzMwYJcox9SxD0tJVsAMhCUGhGuS5wodrPhay-ss78AMZiXm3D3mDe-sA0VVRLaN3HgmZw-kud8su7bKh9z" +
                "Yec4iHaygQq2ySGoeOKoGesVK77fiLlWaYLNtqEmywBblQlkZbOIUmcVmsTwd1yZG-rPIka_eJ9gAE4Te4XgExooaJ" +
                "I4LAdaif1stG-lEZF8RmNlmvm4wdAMZQAqPPLiOwkVAhshMUfavMeViGedgk57y3JNpgqQuX-sEI5NmNMFW47wR3Ae" +
                "sCpuuq_Skqj8EdeWWaIwh-L8iDYCc7N-tLhNwgJOpnI2pH-CpgVShigKi6brIjB4QEV-JtRzKFZ_ZF0wM9GYTNsBM7" +
                "dXlxPUUVjLCyWFWYScRdwHypH_deyvaEjny-0DgpOuR5pxBWtFGEsoAQJBmPZFumwYB5dZkyBRJrQPUENMNw0eZ_1y" +
                "ql1oFIdTQCQgEln9BFfCPB6MCX8kZknPovhJmq74BALPWaINeZhniI48FGf8tz8VdJ11Mu7qxrNiUHNApTMcke3Aw2" +
                "qKl-NtFeR8Ou6fqQH0d2ShV-GvCcuxjKfUdNU1y5zYhlu6ZZwvkZ39jKl-t7Eyw6rAEnUfWA2hEXXMaDqBVRYvqwhi" +
                "M0nboODhWUJUW8OEpBp9eI3eel7tRFViiZQ7KsZmUBVyVfGJQvh7DM51VAvUUSi_xPQzsz--yWJ3DFmYWF6eMQk7Fd" +
                "UXu7HmFxMfuNNGHMypx8S9RqfCiI9OfOeqwVSaa2MAd-b2cgDAo8qVeCGcMVU9FRwrUscVeltcJI42sZiaoXFPUlyA" +
                "KncyajZ6gZhFNexIDWiSCp4L54nM948L-KcoFnZwHsueAjiJwE9dcy6kUtyQ6v0_OxWb8OuM04u96GtOld8wVIcB7Q" +
                "E2fd7g9XTCdShgpdmMgNnGKrJM0A2Rbtmnn-gdxGbyArJA\",\"priv\":\"biUK5NqJzXzWEAN0F2zzkrEr9Rp_QX55is" +
                "_j7VYuHCQ\"}",
            flattenedJson = "{\"protected\":\"eyJhbGciOiJIUEtFLTgtS0UiLCJraWQiOiJjbEJQa3ktdEVsUUdSYThBUTFNWWZNUHZmcW1oT3Nf" +
                "NWxJZWpPdXFBZHBzIiwiZW5jIjoiQTI1NkdDTSIsImVrIjoiOUdINDFMenpHYXBiUGFPeV92T0RZVEh1c0ROVjFLdl" +
                "9xVnlZVDU3b1RZSlRqS3cwOVhUa25BZFJSa0VSTHdQdWZIZ1pKU1FpVzNHVGZXMVNiRVpmNFhDWjhic1ozY1c1U2V1" +
                "SlVDNmlvXzU4enM5SGR6bEE5bnQ3MVp1eE5XbzFvbUxkYkZZTzRnYkE4SXNBaDY3QnB6RS16eVVkWGlVRndvWTBTMD" +
                "RpUE5RMmlmc0VlWEVFdW43ZXJXQ3QzbnVYdEdXeTRxMTBSSWlRcDRWdUdGdWpRNk02UUptby1NVVRJdDdzOGtGWWN0" +
                "Ujk3U0ZDU0FFMEZVYnJqRnlOMExsRG9JS01VT1JUWHVpdUctWDNyOFdEdEFMM2NpTGs4T0RNX1NRa19veTlCSmJJYm" +
                "RJT0VFZk9QWU5udXl6VHhuNHpUZDFqd29zOTVpUmRxSWFBR0JGaTJaajZOcWxfWWQtWU1aeFB3NFQ4UGkwb2R5cGRZ" +
                "YjVZdVJZbDdHWlItamRTUEFCSjV0dEt1X1JSSnlZODB3ekNUa014WnI1bVUxZXZpWU9WQm1DY2RTcFpfY1p0Y2ZxNz" +
                "NKMHYzV2ctd3U0QmdwWFR4VFZYMjB5aldTaFY1TlhHTjE3Z0pwcVpiTmFMTFVpMU9YRk9EaDcwR0lhZmNqbmFiVFVs" +
                "RDJWR3RMZnBySGMyVlA4VHR5Y0FLc05LbDNSeVExNDB3d2pONnZMRFljRUlyUUt3UzlUZURqcXVpTVJxeXlKcHpYMX" +
                "FCTTRSVENnMUdEWVNKSTJKQWVXZDNWbTBwOUcwRV9DS29DOTMyelB5c21zWnFoTFBpNEhjNE9vOUZLb3haQm9JLVI1" +
                "NUM3NXg2TFJrUHNvRFRJaE5BbW9yRURiOURRcTJPQnZnZllwRnB2ZzE2TXZVNTFVRURyUHBBbFRabWVWcHpxay1qR1" +
                "huc2NjaU5relMtLU05SHVUb2ltY0RDbTNUdUo4bGxfcjV0T2JIVXZxYklBSGl4MGJvX3ltelR1WjRVSDdyckNmMk9s" +
                "SzhGbG5xVkxwa3JmeE9uY0tadWVWUGs0NEE4VkEzX3luQmVzdV9ORGtJcEFUaHhoYmEwd0ZmYmlERVQ5OFdYNHhBNj" +
                "lfU2RaTm1KMUM3SklMWHVzSnItd2d0c3MtZlNqZ3VKdHVpR1pUVzR3UWxKNW1jbnhFcXVKVEc4Zm5UcnExRVZ4d1R2" +
                "Rkg5akZlXy1uUWtfMEEwaVFaT0dBLUFfRUZvWHEyeWM1QnM1N1NON2FzQ2k5YnR5Z1BvTnR6cy1VaUtMb1lJaXF0Yz" +
                "lHRlUtbXhtQ3BSaHh0WXpaZ1o2MTRPZU5temVFUFV0SWVYT2Q2ZDdhX0l3dWdkQ1lfaU9HOVVZNnV1QjlXclpuc085" +
                "LW1fYUdKQzZES09VWXVpUVhVRTVaVS00MnNicHYwdDFKUXVVZF9od01HUUpuMVNtN3NBeUppMTlYcTdyYTNtcnJVY2" +
                "FGUmk4d2J0dk5Ea2JRZ2RLYmduaDFGMVZRU2lDWk5JRk1oTTdBVDNaUmdhVjhVZndYa2hmdHhoUTdIYmNzM2ZuNnZM" +
                "UjNkLXJiQ285QVFULUFlUW94LThDbm5DVXBoSHczemQ3MGJBRFQtYTFRQ19MM0p3ampDNEdFSTR6NmtKMno0UGNOa2" +
                "FxN0hlcC1RVENiUzZ0NE52NVZLU1FLNXc2Y0ZNclVsTktWNHpFTnBpU0RiTWk0ODZTWEdlZE51R0ZPUUVYTGtYYmJP" +
                "V2gzNm5adVVEcTh4d3B4al9hemN0OTdRVE1OWEpBVFpXRWZ4ZjBBQlo2dnlyMkhhN0tGUWtacWpwMGR1bWVmTzRtcG" +
                "VnNm5yOU1UaGFyQUMyYndrWVBVSV9EQXlZT3hPOUlGdmsyNDdUMnF5Y3VWSVBWNzV0UDdmSk96Sk1wWktUeHZjdTRJ" +
                "QnNFOW5hbEdXOTMweld2QW9Hb1dsdkxRZ0ZQSm9fMjI5TnIyN25IcWZfMzRzYUpidVQ5RjBzX0F0THpENjdjWnYzWX" +
                "JjQ29XX3NHcXUyam9pZ2xRN0kybUEifQ\",\"aad\":\"VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc\",\"iv\":\"GRZLhv" +
                "vj7vBw-FZm\",\"ciphertext\":\"D5bqaQekeFnn_YlzsERq8jp5w6Y0t2gulaz_ql9AIqozptDIHEAaYwGJzfgv2W_w" +
                "oeFLXUnnZlnG_aed4vvmFi1r7CLamiwk8Xie_bPEt7Icffle4mjj8DJr5KZUNNfStrKH5_DJRl53dOEeuAhYdXU08O" +
                "gBh4ezaTx5I_2fDqVXSGfO5sAWHINXWEPsrf1k275iMApQthhD4aAO2hYLAuAGwFGsySvXoj85BsNH3vLALi-H-RSo" +
                "XWNt64OxLyMXY6L5TVBBaSnn19-h6hZIZU7bVQfckoSKftZphRR99hWxZ2JQabTYQMk_UdW7SUBJUJe0s47uFrKC1T" +
                "468hp0WFenqHZjS2oaAodaCZdIayGt\",\"tag\":\"8A439opYUyFbYJdDno_Bfw\",\"encrypted_key\":\"K4m6zdOhTu" +
                "o7VRZuZOmmypBM_WxLAI16vZklK3EnnrPLTyXKrUqySJOIn6TPhnn_\"}",
            compact = "eyJhbGciOiJIUEtFLTgtS0UiLCJraWQiOiJjbEJQa3ktdEVsUUdSYThBUTFNWWZNUHZmcW1oT3NfNWxJZWpPdXFBZH" +
                "BzIiwiZW5jIjoiQTI1NkdDTSIsImVrIjoiUEd0ajNSUEZVSTZwc3FlRFNQbFNMcG5MTXp4dTc3RmNSSl9kOVBQZ0gt" +
                "dEVYT2RSVTJNQjBicXhXekYzM1FTMnVnSkdYZVZJQ0VqamtNMkZNVGc5aHY5NE9GdU01MWwzUWtxNnYwbzdXT1psM0" +
                "5tdEdCN0lYMzJNMHBfUVFaZHBtVUFUU3REYWtLQWV2cGZzV0hRR1dqamx1Sm5JTTlqUUxKX3kwbUhUZG5yUnphZDEz" +
                "SW1Zc2gyWHpmak0xRUtQTFlGUXV2Z1c0QTJLSGs2UXQ1dVdlSV9SSFhVUG96QUZCd1JjbFlKNlV3T2g2b1JMVEE5OH" +
                "N4eU9zZUx5bmZqcHctTGF3WjhFelZRY1NoY25naG51dWV1RmpHeUk0MUZfUUJyTkZhVGNBbGhUcTBPbDFLaHNFaGlr" +
                "ZE1mdkNreVNXSHQ5YUJiSWw2VjQycjZVa3hPdlRnWS1jRDdHcFJJZ2RqTHhtM0JVZkhsdnVmTHpyLTU1YjlPNXoyYW" +
                "9XVDBCMkYwM2ZYdHVadmhjNDVWS1JONFFqZEl3REhnMzI2ZHR1bGdFQ0ZMd1ZKZGFWc1JvRUdyTUxaamdGYVdOWkNK" +
                "TmJyWE16N3FZZ3h2NV9JcFEtUWtZRXVmb3RUZG16YnFpVHl0WlBtSWFZMzFJbmpTV1p5MGxyTXlGWWRHanJ6WVNZSm" +
                "05SEtkbF9nODlLek1jempTaUV3VzFhMm03aVB4NEZ3Wktlc29BeTJRZXR0Q1VXa1JLS2VIWlgzQkdhUVgzUjh2NFd0" +
                "R25pX25uOGgtOEcyMnEwZEpyczRjVlE3MEEtWmdFWUtDQzVWWUpocThXR01meTNIMDVlRmJQeHJxOTlhOU55VXFDbW" +
                "wxQ0RvdS1UVTljOVYyWjQ4QUgtSW96Zlk1NEUxdlQ2cFlvTnBVWFJGUEZENVJmR2tOOGFVak9nMHFxY1NOR25ydjJQ" +
                "Zl85MlQ3cDZFX0J6Qnpwa2FkNTJ3LVFTTzJvQkZiTWhoWEttRkZ5YVlWYS1DMHB5NmVOdDVhQzBQRmJBVTA5eUg2Mm" +
                "lLYmxNZGRJQVRsY200V29DdkcwbUtURzRkdTJER1o4RjVyNUtSdm1rUERvMDJIaTJoZlZ2VjdOZEowWFBNY0N0alhk" +
                "MnJKdFJIekk3b0o4ZjU2bTA2bllQR2h5SHJqdm1Zd0pZTWxVZnVGeFZEWGl1LS1nbTZfNlM5c0Y2WVpsQ1dHMmVoeV" +
                "VRMzlQUEs4djlKNE9OeWx4NEhPOGIxaHJGQ25Bdi1aaFhCbUZ3b1FQckl1X3Rpdko1dkZMU1laNHAxTTVrV0JvcXZM" +
                "S0JBRGR0NGhqNUVmdThDU043OUpKZjdYbzIyczFEczJTQnQwN3cyRUxudWhYd2w2N2JscUZ6Z2Zkd2ZURlc1cUFxbX" +
                "U3ZlJ3VFpFODA3a0RfWl91Wjd1NUNmS1NlN1pKcGdfQkdiUHYtQW9yMVFzMFJBVmVzVzlOZFJhcjgzNUZDOW5MZmcx" +
                "cDVnXzhkczJZZ2FxSzN5dDJiYjNieXV4QUo5RGt5Snl6a0NCaHBfZm4wSDhpejRGUVVydFFRM2ZzclF2ZG1qbndJeT" +
                "lsdkpwU0dxMlJKQzVGMTE0bVh5R0Jwa2ItX24zYk9kSzczRTBKdllQSHU2S2JjbUlvdEpfTFAyVGwyYjVHWjBUWENx" +
                "MWhsLXlDcXF4blpBaTV1NjJ5bjVNc3JmckhudFJpWnZmZkp3UG5lb1Z2S05lMHB0VDhvT0p4U2dwYURzR2dQbjdiOF" +
                "kyaDdUTHMwd2pLNmoxRjRrWVVTVkV2UHpldkU5SnZ6ZUprdnMyM3g1b25fRFEtSlpnbC1RZDJJTUF5MWZQRnhLRDAw" +
                "LVE3cnVBenprSlUwMUNjOUtkbkFCRmhDS1ExM1FQYnFLZ2tSYkFOZWZBU2JZcFBJaWRGcEQwdDdhRTBFeTJSUFFMM1" +
                "ZGQWFaRFEtb29xclRxbEZLZkNTdGlDRG5IdUQ5MnliMVRzbDlpX1hxemt6STNLYkVNd3BTOTVMWm10aGJFNkhDOTUz" +
                "UGlNT2p4UjQ0NFEifQ._f1otx5mIKqbhyDDfzk4XHogaC-Gpqra3fJ8bsYN5_D1r0YATx1vQiLkq5aphuwd.HRUgU3" +
                "e5dEtTx7EH.6Vtnu3GlZWv4OCdwA-vc0pjJStf-A8jr6fgTAydJWpCxYyz0WYhu0eoiRk5RjTZEiHH0KKE1RtjrnGF" +
                "6EX9NuONxrZwGbw2Z3RVqc34MtLJQvkdQ_JLkqg8QL25RGPNCk7IvZW5obfAlkJlxfy_Cf0h76G-W2cCBmz3vawWPq" +
                "H9IslL7-osvMjTcED0XAQpD96q0DIrjRGzls7kEHrLp311VB7ir8xORrzEtH-Cn4M00WJbcLCYDyKmThEZ61Q8pQDT" +
                "TlHbyOqrp-UU2wIxbIKAwHcPaKna2ehNtOzzkD8uy8iqU9X7fhGlIKIUQIBJZPGQKxqGMUyhx2zGW20K0ocJQ4wYB-" +
                "mNquVzJt05wWlDn.I8b81u8JDAfDrZLQrLpe1w",
        ),
        // HPKE-9
        PqAppendixAVector(
            alg = Algorithm.HPKE_9,
            jwkJson = "{\"kty\":\"AKP\",\"alg\":\"HPKE-9\",\"kid\":\"BeWp7Y5tolX2sSYMKIaG6WUVE-arTKcS2Ok8EgqFqrE\",\"pub\":\"ZEb" +
                "KruTLTRJZf-UygOWQwuBNzChq8yuhGTVITLeU7emGD9tF9oFEy1BP9hmBRWo84Zyjr8xlvkadCNyu5iOfuoIC7pA5J" +
                "Cc3A7BNp2ZK8TnNPTsYJ9BTicjChlIMMYKVSnk9WjCj3EqM90RaRiSHYxMUJ0VV8fY_06BqrODCwNO_6BYGaaxHszS" +
                "AVparmkEiSQOZwyB6xsc0dsU2MGVGANQDBCu3NSs2gZmN1fslWpxzqyN4YtZhwkozcmsGztObngYHXEtgqpo44mKqX" +
                "HfMBIxjvsqgZ-vNzGyp04OErotG5QOeu5gQZquZ4TlS7JqxjjN0ktJ9Wqofvlq1i0JG97VL7aJ0IHJpnFl8-4cbqwq" +
                "7-Wan_9U0fJux18PBDBq3jkQiwLiXZOk9Klgin6BGwpx-JPedIOOEEEnKLpQwg3lOZGuHfXGCT5BkGfk4sVVR3dg7u" +
                "MvC4yFS5ftvggIWfMPI4LV-3DECG-pDe1vEpQFE5EwSBHUhpyjAWuMEHbpTKau5oGmVAIYXRKZfZ3CIFQV3gHoBZdZ" +
                "QoRhEXzKmdkPB2jJI16FnFGUK_GSZYsXK68IUk_lEnihTadnBEhM78-wh9ZtAXQsKgQtUdWR7nFt6yWAkSQIegmJzz" +
                "kEw4_FBrNYUIXC930h1dYi1sZw5ZHo3dmY3Viq4pLiiixN9LrdzV6RGIwR8fmpqbqNAc_cVsFePATiHnwBQ5kej1BL" +
                "MAkUfYhJpX1lV-9tloZLA6JdkRoAeXnEvIxyY1TUYpugYuZUeERwlWygVnOidsIi_Apo1KAUm-TocR6m0zGtG2YQ07" +
                "mUeI2yqbctcg6EvYVVBLDu_RJeLFyAw-Xd_WXgWNoIzoOM5CXLOtDCcJwMoLJknW1dgNxdFZHG1mQg9T5wBMbEBpjK" +
                "8a9oOnfxVblik3eUHYkS7TVhKSqCOuyOBzDQuVtHAt9Q6OCoOguqUmJeBV4GSd5IPSnpCendqBjEKZ2JTkNwFkuqqb" +
                "milEnYMHEOtMUyveWZi6_qm2kPG7aVcjFV9U4pXZEuRIJcugvJUH3qw9UQ7smgqsaJMFzrDVsAGQWItDJxcEOgBdBT" +
                "Aiit99igYmAeEyNoK-GQ46OYsNzq5-CuCiCGJZKNObWhddnROkmY6jFG7K_k_RgvAj_aW0oPIEzGz0jBtZqVDMTFHF" +
                "6d4q9erpHOaO8h9e7k2nnrGyHgkJYOPQImVrLNc93OEJ1qLzUSwJaho8KqwNlOHqDuJgmKoSfEhqXQRfIh68qNqZ6S" +
                "C9JYJ_-lwpKk_TQUYxJUdRkHB9fgkBwyoGsi0nLpOhMinsIc32CMyHMqvBsc9DlSgmZOBgiovynEtj_gqdVZ3ZYwDA" +
                "aSaXTG7wLMyNwBfVycm5TdMQeZs8dwu6pifo_UYzBhj1EY8u3IdS3OVajDKZqkw9zeTacE2kwVsCkDOK_y-wQXEvyF" +
                "CbAYW3IANbpAuIwpirGJfFTWHIFEm1CqL4FXPt8a9DusGHQCuq3bEkCtpnRiOTGOqgVSZSWkuoxbGnluihrRc5NYY8" +
                "7PCvMSRVxthHPS6-Af2yP_HWMkcfu3DwNyCFxBJgfvtXGLFSm8Zq6EG4zipdIVLeDl-Mg6s_8jDce27ki2xqXVQWA\"" +
                ",\"priv\":\"tQDSUt-Mgd0LNFiUK9VEluJnrtg057pCq97A54EdbiM\"}",
            flattenedJson = "{\"protected\":\"eyJhbGciOiJIUEtFLTkiLCJraWQiOiJCZVdwN1k1dG9sWDJzU1lNS0lhRzZXVVZFLWFyVEtjUzJP" +
                "azhFZ3FGcXJFIn0\",\"aad\":\"VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc\",\"encrypted_key\":\"FNPUnD-x_KD2" +
                "ZlRpfS1i5otH3zXS0p5YqAX1IQXDg7KkVDfPrigLJiUX2olBxmMcer7yXyH1L1VMt3AnbWWHAH68JXG4maBWMtpy-a" +
                "hh6X7k16JrzCzzQCuRWS2qDMNw_jjb7L_LiR6N9VigfKC63i8D5fL9P3y84jab77h5BFeH_px4XNXdj4IZpoQbrF49" +
                "6F3TMCpj0F7VIOPOH9Vjt6gH4sOAvkeuX5riGG9F0dhN67GmRHAeCZyW8ywvfzjADZnRG0_SX-bfcmICTJziIVy4Ka" +
                "EMH0YvmIrYmQe9jI-XKCIoeSQpXbvXQtniw6vWhPV5pDldRF89fshN1VIhTT2zsP9of5loHM9DJp7ac8SvhRIPm2GH" +
                "ocU9JtRN0MIkeUEqLMnJlp1dBJl3D3qwcOTvAO0A3ZA876Xu8Gsgcn5VsJj-O1AN2eB08BR3NNGDuuUsgxPVXQWyAF" +
                "SQ_UlG7IVRp_8__NxfW4cbpCjcE9hvvlQD-xFS0a6rQOKImWKzwKmY8GiU2SUEAwN6rSPHr8JyGfh0YrA0--FgPuab" +
                "6PPGrZ1qz427SQIxlJBCipWPLlhJzvbWUGCw0g8Tk2DQGnCBMZNc4lBNVhnKedQ57g6erNBh0MOZSXj-SLul57DSBX" +
                "guw9jMUtsJZoF8PjIc-eSrQrZude3S9illlCRM1dfSaxPk825PQjBFlMnEb9qe-Uc65ALr093ikk5eYF1mUJ31EAJY" +
                "BVl4gU6RmD7Dp0Iu1X1zwxB7JZYZCqUOmhyB1lf8oA994ChY_VkprCF_A0NcLpee8iW7d077OVODp14M4w7D6hPLJD" +
                "a4T0GDjMH-o21b2n6YqoxbUuPPGAPCypb7e9zGliZWkpIyBXzvw8pwQ708iFc4AMZswlS8cYiS-6n3VrGosvT5UplU" +
                "HdpPONfN_UYHOFwIWwErmxABUZbKNHWM0t1opDlysAIXm5lSOf7NFAVA05UQGofBty1N1rnSey6ElXk9lf3gdxKDfk" +
                "gZVqKlTiuh54bm9L3Kgu6ZLKqTyxOWYiYW2T2G79tXyLAQDrl6FxRwlGpUWGhqsmN_MSImcSR3R7Y7uwsQshS6hg7z" +
                "XJo4IQ3ok7-RvP1-bn9d9goAHPSYASnrWAG8IsIFRK2yJyAEIiUNL_tFQ3TulU3uEgJIECrqKn6jFcLQ_er4AnCEJy" +
                "3Old1rXxZsMSLhHuucqhkByUT2iP5jsupSeTaCgRUKUMQwJ9iUeLAp4aAIZAertDuVVZli5fRrFByO6h7wZ6ewNkNe" +
                "n3vwFgDU3V1_xXIZCo_GFghO-oGMysxETIB-IvqRH0qLWNn0z771zagoT4Ri2HmQNRcKmA9uBpSpJ2nYIkMJ98CYm5" +
                "kHvlgZgZp_YEffITAXZ9drxobjxrm4o73l9nhtDdPpY3D1ztv3l3kFX0K2OdpG5whWZ4kuEYmPuugT49EVQXS4Xdpo" +
                "_aS6RNKwc7ffpbhl-ztL-H54o9-NIoveutL8V957RA\",\"ciphertext\":\"V4iZyqGIdT83y_Eb6dE2c5l0-LMzKAXV" +
                "nJwmXt9337d9haaaHlGYFUKvF3zvTZGBJ2PXLQEFWmqZ59lseWeSGA1TklJIWjQbb-1oCdE8607piGyFiGyjlsd5CE" +
                "zfJuVZXmYQz3J4g6NIHlMGIoKTx6aa_A-qYkszxoKdlvnmwHLhm95vr9k9GNxWIblWK-rJkntpPTWecV7Y1nI2yb3n" +
                "zJUBDfqDzfKb9YW2x--8KFs8n4RcSZr3d07RCB7QyxQKl9AFd5n5thTO4_UcRChvfc1aawFV4lnTHCGLRAwPo9P0JM" +
                "Nf3v51mfSstGwvRotRG2t9S3IWG4C_94VOeEVZPlclmt5uYJXPvQ4Fip4RHtwG1mRFRtTTzTblfqELzPe0VA\"}",
            compact = "eyJhbGciOiJIUEtFLTkiLCJraWQiOiJCZVdwN1k1dG9sWDJzU1lNS0lhRzZXVVZFLWFyVEtjUzJPazhFZ3FGcXJFIn" +
                "0.ZMY3Ynj6V0Tflad99MujhmvSUTEYP-PETVMxSGfdKWjz1n2dvNmUCMfDS-pAzsh3lny2RyTHLFsUoX_Hl_hG4QYd" +
                "1nZm4X9bgWpPx8e5Mhbx9T8hGRbf8S1q3mkyLyIQNBtPW2KJMAzy6d5MQiJy98V4cL_-GFFUde8gvY1pIqfXSLC_BB" +
                "mvnA2DddcGPvi3eKco8PDY2HVNMQlCusFnnYVcRXiRc3tLJ2sAYIdavSJDqUV8QxiOqR6J0g_G0ngqPoP__bwNbF_U" +
                "DU4_9flpBy8pQS2P9nBJLdYBi5o_zwdUXTKCSgzUEvxrmr1YrGE7oPczjviXzBK-fbMWS7ShXFQ-ILzAccf2yb7hef" +
                "76AduEi9mnS4D6SEsPTEpFUNIrljED4J2QNuYOMlYCTb6Gen2h63FHZmTVMyXqhnKQUjelpg_qoD0L3ASUxRUC10YR" +
                "8zidpA4MKIRGXwfN1eeqQc_M4hyurMXLBOSjrZqCsKtk0KlgtFx7AmgZHULmYUcKZupfjCjPpMOAn3zmO_MF3NrsKt" +
                "YofQyF3USoVfItSsu-KXDTU_b55EFZfD7ur_4X_Wg_7h0GX_2SNzsRCyqNhmucBPej7Sm6spDjPfYXuyFgqrEOVVQU" +
                "6wMcONJLxTktTxciYcXI6gaCOgXgr7zWAQmP2E9UqiAq80yaaM5-WMwUUB1_VlruaqHy7s1cNBq3U0hC3a0C8_QVgx" +
                "TYYIZa-IEsHjx2DoLAOgiDrfQYQPer1YVXg6A-q1lPPO-jcahyfUXvPDsNfYJTRe1HvUXEW_IOZOJhodTyreSPLjvR" +
                "Xhw7MQ4ghScbKusuPOwP3GXB1mcRiG1V1dQumJ5PPD0-b4dO_9ygcZf46A1excJrE5HeJ0SY6Ukue9uib4VEXeQi8H" +
                "bS8hycC38qejW04FIZLukqhSXHST-pCoD1ztFd235WCIFQCsqOUOR6ZxHyO_MnlujxuYGoU_J7QBuuXRZMWVLo6rwK" +
                "rUqOkJVqy9UpYFwTOOG1g795uCkprW78W-kTRfiWkVjPReO8skg3u_FpvUXdSIbJ-M40xUq19DsRN_RlFaMXX8b3m5" +
                "NjDcBPJpPrVlN910izuecSJOalsPsrp0NWSXkQI42FFK9Wy0xIC7Fm8AZM-_5FnUkGyuqWSNLCkWPjWWdK9NAnIkkH" +
                "Arv7BHvpQSm-FCeTgFCQIvVSlsjXU2-Nu55w-D0ToW6MPIVQHWtQKgUwJw97eQQ4Ni0Mgl61IeejrCaJBTfxJzsM6X" +
                "7evU-9IY61WJJAFI5BcmUlcpaHm0aLRuLMGLLmrKsvOfEj48AqTHdI13jL4KVME-bRYz87twX7GXpGmNLa0X3PGLus" +
                "Z9gH91xZhKu8rK29oSAJM3T4XRP5qO4_8ETE9qZ6-QAa-b5dmXgkcswHwbS09WzBAx1ePVVU_q-a8U-6HFaGswk9bh" +
                "eV0aoYSPXK_J4PKVM-R7YbxTO1NiOviY3E0XGJJHMp8M4ONbAYO6laXw..W8wioV5NhSNz-rqzlPSWOPkjX-bVNx_v" +
                "Ciw9rguyL4dgG-rOVJqyBOvnukWT9V1v_ZmtXYdi_oAhOmCSaF5_D1DYNWbpajOSX8m-j3nCjRaJdAf5N1r4XOw00o" +
                "2BTdU9b1j6ZeJNB4I_71HFoGTVCY11NJbbgQBzoxWpMDQkn8cCk9QkCOqukakoK7qRB_e2dJnujcGMTIr3s5n0gTZM" +
                "kEaEAWdP3TNoQf-0YmCQS-4i-6qo0nkcUUYCH64vASVh5zrPNgCODOoFd2HF65gGKEJrCEcVefLkYVCM3Zk2PPvOaU" +
                "SI9eJqbKB9y9ieGxFcgnlLcw8bY-4l6fKjg8mI1H2ZNVRXsRmO0ycR6_7zzBfHUNklpp1LiQ9wGiCTh3VOGA.",
        ),
        // HPKE-9-KE
        PqAppendixAVector(
            alg = Algorithm.HPKE_9_KE,
            jwkJson = "{\"kty\":\"AKP\",\"alg\":\"HPKE-9-KE\",\"kid\":\"I8THo1KoAq9OG96cJTyk2WF8abZqb3kKKHgdfajHUb8\",\"pub\":\"" +
                "8rGsDcYDVYgHXJdoG_y4snlf_zZ2J7IJ_dyGafoU-8PBqdSb4dKAAggLvULOi_kwqxCdLXqh7sinPlUPEQAXeaITnO" +
                "kYJhCJN_tpWBBbZclC4sAXNHItUAV4KfAmEgyll0KiqKRohYQjhwSlSAQhA9NwAPJhYMgZPWkDf1zFJexT_prKclLG" +
                "RzU-AkuACumcboErJqGYIRdXVfN7JqfIXfcNI_QCSpcpuAk_wMOWxOIj2WxdCMMfd1QBFKoAi1cM-_cuL1JWwOK5Ss" +
                "C7FKg5YJZdZPJ53RkFUusZPrhcWsZMsOFXJmgOjeV9bUWA1npKEJt7nDeU9EGbICVel-RChriHe1tcx4OFgUCrCBvE" +
                "pJl9d0am5jqwYQB-WmwVZ3IFVHM2c5NCb_MHhknJsaCqrSMmEUJ7XBpTWbdUlMNMMiq9Pcd2WwvMyoZmNac_xKmk5V" +
                "xkBqorWUZ3ieVwcGYt7cZO2mvJwilCccsz6TTIZnuymJU57-J510EbVfGXSBN3_BCpfwHAAqV-rZab5oWPFeYQikjA" +
                "HieblCgN7bSKl6U-NCpoaPA-n1Q3jMY-vzFy4iaM8ThfoXdzXQo0oLCvyOZ4aqlv4EqYQRFh51RN6Jkyk5eqUUaHma" +
                "AV_yyj7wBEkZNIDWNOy7ZAunaDl5tXFpUaPmHLQ4RQV1fCA8Y27gQ_4nOY2zdHhnq12WOrvNN-DrdGI0ShpNWzARMt" +
                "M6yiDXUV2yR_b6KTDyq0YyMzQCHBQhscrXCN2QxXd4hHj-gjZzoJlim6XybGlrG6EaMkvIKfwuhZ7oxRTuC3hGJBSk" +
                "MptQNg3Th4luol-Fl7WepM0vOYOVyYdRANeszJ6WTKZJCtzUhPcSBzeImXaDqNeCAt9jIBXpoJX6m8RViM4bW8YgtR" +
                "6vK2ceNW5yWCAfOA9NmiBDAhFaMNTnueistr2eEJhzFZ2wJsT1MG-vG2EIyuUNBqwlNjVvR4vfEAWOmeBuA5v7By3y" +
                "csOMFv2hk2eGssIzmE86ZOj5Oj11QWFPRrSMx5zLdDu0ep_pPCYNUicStcDtIvy-pfJ2uEdBoJ5hdE9duIGZOlTeoz" +
                "IWdeEcBrv-sEJmKk7hNeOSBpVpAlYDTDTVpvOik-mJAR_hbNnfCY55sFD7C-zxOfrjQdYwWLDSSH5mV4IQKzseJ8x1" +
                "w5cbWWzbUqF2pNZBDEAjSpiqqVxgOAikaOwzMaWAERNOeX6NFYkmga2nREl5t46woTvbqBTSxBMOxcS3KCbzmTcqrL" +
                "VfS9Cci5DaAdUjad8NzMQBoHywWIAFTA8Bl4p8cb7GqR9FcJYVsM6QlcjcGCZ5KhahgYOlBH5lw6bRMi48JzHrRWa1" +
                "otXxmXprcLF4QiBKEZfKpHrSsszlCAKOKytlG7_xtNPRZ_UeZmeTRiyHWVDCcQSzM2W9U_7hfGa-BErmW20CNBitqW" +
                "ZmEkmGRci2KxP7cJceuTXjpYAcVWm1x4ZVN1_JtCisCU5egDoXIi8uFHwZigKhcBUBIS-AepvSKNdCA3HqeWzydKaR" +
                "zM6Hd1iEyiOQZdz4pcGDrkcsbOgiUpCHGM_OPeIAPlZ8DqRjh6Wxa8O8YwyrfJZs6vLUcAjW-Jn5AaNpQFWU_VdbhT" +
                "DQ\",\"priv\":\"q_aDEMZpRAjbiqHwO23vKcgImYieSqUsCK7wWZEsq8Y\"}",
            flattenedJson = "{\"protected\":\"eyJhbGciOiJIUEtFLTktS0UiLCJraWQiOiJJOFRIbzFLb0FxOU9HOTZjSlR5azJXRjhhYlpxYjNr" +
                "S0tIZ2RmYWpIVWI4IiwiZW5jIjoiQTI1NkdDTSIsImVrIjoiVHd6VWlPTlprbjNvSEl3RU1BX3FXbUtRU1UzNndNOE" +
                "l6NUItMzFzdEp1dV9BV3lfTDFSU0xxQkZtQmNlOEotY25hUVhSczk0eVRIT1d2Z1hDMlVuektZdUQyay0wOERaU2xU" +
                "b05nZldPaWl6UEV3a2FRQ2dEcFZlZkh2NklTWkctbzRoS3ZrZ2ZmVkxiQTNjdUhNOW14d1VKdTJGUWdLVjU2TUhQZz" +
                "JIbDBLQm9ydXlQMGU4SUg3SW45RDV5V2R1WjR6SDJjM1lac3hnSXZMSzY1SU9nSVNvbDFEOHZ2M1k2YnptS0tUQlI1" +
                "MHZrZ3oyZ3JESVNTMjE5Yl9qM01FRWFXeWdZNFNxQ2x1S2lzN2lkWll1SzM0d0FiYm1MT0tUWGhVNmxGajV1Nml3eT" +
                "JLX1MweFJVS29kZmlzU24zOC1hRlREcEtSVEN4Wk55WFNSYWNHOXBMNnE2Q3h6UGZ4U2hHSXpjT2JTYm9oREdTdkln" +
                "RHAybW1POFV1RGNfU18tR1lDN2tyaEpZNk9YRDBsNzR1OE5KQ2lOVGU3LXhPWlNnZVoyNVBiWm9FZXc5b0VINVhFZy" +
                "0tV3MyZE5uTEpvdEFQaXN2NkNDZVVXQjFESENVUXpqSnNZTThfaFpKZ0R3RmZydzExOEZwaWJVOFlDd1lNUEF4THpz" +
                "cTJjLTN0MG00ZnJEcFN0RWNnVHRSM2FnaFlyYW5zTHJmcmxKUkIzTmZpcmpnMFRYdjBEV1ZzM18wRUdqNDNDOWdGMW" +
                "RiSXFyTmVpYlBVTGRCRVdZNjR2Uk1IOWJBSGlzTDE0NlQ1RlBuWTRiTzFhTldCNU9tZXJ6OXBGb2Fhcm9McDl0a1k1" +
                "Z0NqREhvdmNORUFqNnBNVHhFa2tJMDhSRHlJSkdqRHc2Yi1ObGZsQldpSEZTQjdtZzJ0RUVuZGhjNmFRcmJkU2dUQ3" +
                "liSnVfV0xBUDlQcEVoeDlqUG9vWm5tVGdXVWtVNHdtUXd0WHk4RzhVc3pMbXduWHpwck5mZF9JRVg5b1ZQQml5VDFZ" +
                "ejFoQnJhMnVpWFZQWXM4ZGdlUWdKYnJIaWVzVnRzNlpuMGxIOVl3c2J3QjZTNGlkd2J0UWZEVTliVU4tUzNrRWZnWk" +
                "JZVEFBS1Z0eS1Eam1tMEZrTTktTW9zUVNyNjVOM1NueEtoYVVNbHU0U3VPUG53bVMzVXRaMDZFQXZXSWQtNEozRkY0" +
                "Z3B0RXR4czMxY3JEOF90eG9ydGpnR2FUV0o5dmdrZTMxeC1VUmlGb2hobUlMSmtHYjJ2UC04dmYxOHhOWGZmR20xeH" +
                "ZDR2dESXJya0V4YXJRSlBDLVdRbzdhaVcxNkRpc1JfZHQzRGVGeEdZTUt6S0ZGLUJmYWJ6bGFNRE5aMjhTeTdzUkRP" +
                "bllpQklkODNRS2FGSXNKZjMxOEZvV0JqSVRqUmtjbnRPNXBsM0FpRUNFTVhfUU9tRXVOamdLaXNlNmZIYW1XYkZoOU" +
                "hRdEZUZFJmRE5QMWxxUTFpSnpTSmhIMlVkMC1VMGFoZ2drMFdOLTZpWnhDSy1oOHQ5WlY2UFMtV0oxU3ZDeTkzaHBq" +
                "WEV6LVA0RTV5VHhlSFd6ZVB5eUxWQzhqazFxOGZhc3FqRC1HZC1tMW9peDdIOHpOX19GblB0UTNrNFdWeEs2N1hsX0" +
                "NpRTJnZjRsZ2FFclZCMDI0czI0SUtZRjVwNEZZdTluaGEwVDJuMkVTMU11RmR4Zk9pajdMN3dORGxLSjdXWTBUNnUz" +
                "dGtMdnBKWTBxNS12NldQYk55dVBlbHdrcGxlZlJocFkxNk5UY2RacGozSlVSU0VWN3pjNzlLTTNkNmR6QzNEb3FZMW" +
                "NlUlhSVUluRDZmY1lDVHRXUVRqd1dXRjVib25uVWIzcktzeTRxcDBqRHZuR2NPRG9NVVhkcm81Uzd4WWJ6di1aSTIy" +
                "TzBWS1NDbGE1N3VzV0VqQzNxM2JvUHNobm90emE1X042clFuOVQxOWJSWVF3In0\",\"aad\":\"VGhlIEZlbGxvd3NoaX" +
                "Agb2YgdGhlIFJpbmc\",\"iv\":\"d8CFuwBEVbiI_nK7\",\"ciphertext\":\"kmsiEt2hnihtuOyfGiFAs26cHoVya0vXh" +
                "z62N6vmF4NnZP879ES3YkengaFdFYG3l16-N7GVar6OR0h-atBeDoMeGNv7QHLE9Pky5arS4kaL4y7j9BcffzA1Lq-" +
                "Hx0cQzgvWu7c9xkOXDb6zS0liTxV6-ZMFHHdHdAd5ErMvQNtUwh8rvG1APw6QMrzb3SGUsmlTWE4-IMgq4KRKKNHHs" +
                "dztLynzDcskM0yyASkO0giKYcp85uzZ3WYwnm5LOOen06Fi1Kj-U9Hd0JmIVsy58mNnCZSeEfLdIGyP3HvLqj4ngp_" +
                "OvNuBKEp12OBbouXpJ4xuPla9FdgLoF3Foiw2GRhoqtYWSYuu4oRgmlXYOuSB\",\"tag\":\"l7BtLt_8bQpsUK0NS-G5" +
                "Gg\",\"encrypted_key\":\"hEaoX4fNiWQ-xb_y31sERZsttys1fGKexhdYll0PkJDtNclb-M9rmeB7xQypVLaM\"}",
            compact = "eyJhbGciOiJIUEtFLTktS0UiLCJraWQiOiJJOFRIbzFLb0FxOU9HOTZjSlR5azJXRjhhYlpxYjNrS0tIZ2RmYWpIVW" +
                "I4IiwiZW5jIjoiQTI1NkdDTSIsImVrIjoiQkxWb1lHUWROenpXUV9zTjVfeVZWOGpWajVqb0ZVSWdRVDBwV3h0ZlRw" +
                "LWgxUk91azZZYVN1OXlaR3gtaTg4TW1sY0EwTlVMUHZEVEZCX3otZUJ5dHlubnVfZnB0d0ptaW5JVlcydWdxQ1hVOT" +
                "BUQXJ5Z3RWLVJkY1ZJNnhkRGFLRTJjTmx5WVRIVHF4Z1VHb0ZSNVEyMEVJM0dSazVSdGh5REx5cTZRdUdVMHk4RlM4" +
                "NFB6OHVCY0VPTnRtZWJ4cW4wUHIyWmFJNld0VW1IdzY2SXJWLW9ZXzRBWk5tazZmOUxld19iVWtFU25oRHBzbWVYbU" +
                "pvcy1DbmlQZ1I4SDZYZWlfRHFTcFpqX1BGRTBmVVBDNW91QW1zZ2hRQ2pNNm4tUnhtbDVJd2xaakgweW9qby0zYkQ0" +
                "SkxEazZUV3Z3UUF2Qkp0Z2dUMFh0dTZJcTVTaDY0TGprZHZTeXZscHZHckctbzNCNXdHYWh3X0JpVDg1aHVWOFRadk" +
                "U1N3FSdy1FOEJqbWpoNHY1eDZVNG1KdnNpQW1KS3NCNUxRdno0QkRkU0o1d3Jqcm9EWlNYV0stVGI5UjJ6MERKTjZD" +
                "TThvX3dMRnQwcGMzajZCWjZKOVFIcE5UM0ZUV2NEVFQ5b0lKSHBUQjgyUXpraDN0LVowSW01ckc5OUR0OGZVY1hXWH" +
                "VkOWFTV3JUekw2S0RVakU2bENmTnVTRHJNd3JNSE9Nakp2QU5sS0phYzRkbUgtMXR4RTdOZUpBWkFnNE1ldVlQQ1NF" +
                "eVNKMUpvcHZtRF9HOGdINUlKc0RIU0ZYVWUybGhCUkF1djNlQmtsY25sSUpRQ3VKc1BGSmVRVkNYU0xMWFBjcDlRak" +
                "VXemFGSmc0VDlzak5BLXZNZ0dQZVpYcUpuQzRMcnhPZkVaSHpSTXJoaGw1WFdWeFJ6a2dZLU1aOVhyclV5dHVnRGpt" +
                "ay1UUVZzNjdyWjBTY3lNUXpaVWpmWU04Q3ZJWHUxUW9zc1ozNlNHN3ZlYTh2Tkt1Rmw4WFhPd1RFcW10Qlh3Y3puYn" +
                "ZLcHBqaWU3NE9RUndJSW4yUVBIRWlEbzU1azJpOWh3aHY1UzYxcHhQMk9Ga0NpTG9TUFU5N1NLckZZNDRPNEtSbXdk" +
                "alp2WkJ6VllkUXBWWjdNY05nTGZoOHZpR2l5SzhObnJBQVItU1RXdTc3UGJNa3JMclZzTHE1bVJqT0o1S2NwbjV1aF" +
                "dCR09EdkwyWkZ5akdFa09ERVpWcUVFLUpwYkc4d2d4Y0JBcTg3TUZfTVQtN1dqZ3RwRWR6NGxZU05QbTFaQklZUlVO" +
                "aGdYaTRrUmNhVkhyb2lvdmFTZVl1OUNDNnZNeXhJWTk2Yk5pMHRxTVdmQkR5dEJfWXI0TXpORHN4TmJmMzgtYVpBUn" +
                "RodkZtT3F3Z2xGZVNjSTZpMkI1OEJua011WUJjbXhzaWFXeHc3N3R3Q2M5Vk5CeHlRRk43aUFUcjkzbmFHNmNUTWls" +
                "QXp0aGpqZ3hhVkQ3Z3BUb0Y5WFFMck5EdVdTWnNuOFZDV2J0dHU1dkhxb1ZaMkhTNDllVTEyLS1vS0xWWjY5eTRwOH" +
                "o2cjU4S1BUSmo5dlpodXoyMWNubzFteW41azN5N210NDRTb2MydHRlZjdwQXBRLWZLMkxibGNBMlFNMTZXMllKdWhX" +
                "TkdOMEprbURKb3VpQXEzS2xQNGZyVS1mNU8zdk5fLTdCS2ZYVGlpTGt6MzZMb19Jcllvd0FpdHBpSHJKSl9NcVFzX0" +
                "xrRzJHZ1RFTWpNeEc4RG5MSlZPYXFzdGttZWpFUWN3cTNOek11S2FkSmJqVlVLNlRncl83S1BTMmRXeFREZDFlelVP" +
                "b0hxZVlrY2lRNEQ5N0RrZWZBRTNVQTM0QVUzNVZNSEtpak9NM1ZaeURHd1gtUzA4VlVhbTJmMThrclQxNTMzQWVSZl" +
                "kyXzVnWVktYVNhTVM2dGZXRkU4MGRNVUNybXdfeTlTOE1nIn0.m33rDckJMAweQB0e1C7cc17C52_oNyzEtnoz5VZ1" +
                "cLxEAMdx5YD-AP7wLeg6b4aQ.l3pLYmere0K8G8AF.k6oT3m_ISW8okLHfAjFYBlTtMpB2rO7mRgkjHRSz-uGHo1na" +
                "LCfzcQlgDKm4n5XmvUnxJ09Z5Xq877G2omHaAnJXWjA5r1zv7_rB7RgrkkU4EMPPfRYlRqlfReYGEv5rH2V0SUHMmV" +
                "ABgH1NbmMtWm2ccwyKtbZEgxMru79aDKbZ8MV_Zkt3hGJWVcQRYljGL-MM2gqWpKn8Q73FT5CX4HsiLI0zn_b5j4qD" +
                "XqsZGz_A66wndg5vcSRyt6F08bfvQ5hptrfdftUeMKn1z7PxI2T3Ye7AI34EIQdIJalrmGMUdzNU9xvLdwWD3N6Cy0" +
                "HFEoWvFNpXVxxcDV2ybCRGsNzP-RlNhOeD56l-6Pf_mG7v.77mxN7ZlNwLuUio3mcxoxA",
        ),
        // HPKE-10
        PqAppendixAVector(
            alg = Algorithm.HPKE_10,
            jwkJson = "{\"kty\":\"AKP\",\"alg\":\"HPKE-10\",\"kid\":\"EkIcXLM8dkXQX6mzrxYWNBY8lndA5H3H-v8TfiSDLfI\",\"pub\":\"1K" +
                "UYqsq90ghiwoFuSJjL1qKhZhRQujGf6cXJtSRSJoShpMyQGMdsu-eTJTE6FnZeUQNtWyNfsRAjzQqYgCvKB9MWZddw" +
                "zkYlCqRSXlcSHmgQCLkj9_TIJZipHIXL1km4_2nGOIQ80PCbxscLN-iyKKt9ikJt1Ks95aa_PSwRnum14MVuHIyZu5" +
                "wAQxPNTjw9S3EnI0ODyDaPaVG5zHqIB-mW83I6WfJUFQRErfRHjTwWhztsYLNkldjHMZYKxAiwouemzdymoIoBxaeb" +
                "XIyLnHsAycKP3NByWaxMXrEpdJMGQveDwbW1sXOffAulTzw7boeHBdQcGINzg7xiIXcgYeq95KmqbNqKMkZNFiA5wF" +
                "pOjoy1kUE9snCwVsV-I_dUrWckargyJNUONoRMOCox4cuziEUU3WkBK9pOBKV1WjrL0kBqBZUy2DhsmJLG6QjJLng4" +
                "M6S4AxAmCwp_2zNjFGaMbLZCoKqPt-FGe_uXyAVqoYeZ2jAfWgQubrRAl3NVd4RzAnQh4hp4gPU_t9mwS7sD1kd3-z" +
                "m0sCiqRedvNGag59JDFAIxuUaw-XrMyVx6dZG5xfOnaUE8ivuZ64iPQ9asASugUFVJtuQgD7pONlw0cUQq2-qVV-QT" +
                "S3SG_Agdn-SDhqe8ixVrqQI0TYmFVAquRniDgEx68NM4jmyPvwuEQeN10piAj9w7jOdF98dutkd6UsQGpPcgXcsCRX" +
                "rN9uSLpVQCJUUzFoG3SBcuUEhh7DOr6mAcG0Zae0c9E5e2qTZ6bUU3E2KZZXub-xcZj7oGSspwgrG2ITd-xzi6aexu" +
                "7guYMMaP4ek3PEhjUFwV5HgtzNSgp9SOQEAPlYJs8mCpE5tNsYquJ0Q3CXYa6uqe5SKYY8MOpmkpuajOmIQEbvUjmJ" +
                "QxjSQxPXcDP0a0ucdbG0k0kshqrPAUWvSoLSjAVxAdgyxe5pdXICkrSjs0LuG7fac0gctlw9RIurq36EF4EitsM0Wh" +
                "AeubkmEd7ghIB_FImfQKx7JaJscx0taYAehRD3lN3dA8m-NNd2JkX2DBXmQyKqh1JslcaCHNYaco5rlRqvpwR0t94_" +
                "nNbklO5oAy25ZcJ2iaAiwAkPSWptfMRAM1P_TMoTFTv6R-qKAexgqtKYBK5_aJKpGjCri4GSkwv1RPeXC3mrOJNAJ_" +
                "8_jNl1yVjVVVh9lDSTQGOrtYWlmHA9jGATRK3eso_DO5ONWRytaY_awbxLJ3ZeSttLZEl3Jj79kd1LigAXFmLiS5fN" +
                "xiqElcjugb3Wx2dNPEhVlc2dI06Nm4nnfIEUZDwzkfDcU1-dJV0PcUCbAbPyoraEqVSGJwMVFkt5a9QqqUXKY03hJs" +
                "TaqEukgM0rYoPlEJ_UuqRptoGFZBWdSct2pEI7muOZA0licZpuYqx4jGCAkjS_xuaFKjieExA1IGySoEX5ETuREZTt" +
                "Ndp9hDKyJQ76wVcoVqlniEHeUTSdxgTIEGM3NLacqxHFVAmgURfAojo2UCx4sXXdK47RtBuQiBf5Z-0hx2DDqvgkTO" +
                "Kzy5trEJ9MhvKctYsYRWQsWz5ly0WTAgUeLPWYWkLXxi5BYAF2KqF2yCatyQ_FQZO7mwCZUB5ZutKQcxAOAcm3JGQR" +
                "sDL3cG2MBlH4UkOihSUNsbsrJ3p9i6HEFc8IVmiViuBtEZbdFZ4wKD1Jqah3ghkjtHbhwLdME4ZQKs5jJZvjGFBsGZ" +
                "G0KCYGKbf9QQ8Ooc-PNjyOqzo2k2y-ETtMCos6KdcnGbyrEBVKk2rKLJuaDF_CQ9q0YQdsQ70VaBjeckNGLL22Ovhi" +
                "VN7jbL1kJ8bubIYeymm1KyLRcT0xmpDDgYtvAsygUdQykKbtSmOxhHZrcIFeKazWWe6qcSZCOML0hszyw16MGUiLtV" +
                "fEAvp8gzrGWQFCA6aDhrnSs8YDMAz5Yoflp2wai8H7gC27ltycEpVsWz9oBhQPcmq9C6h_kX7RqfrtusXPBai1pGXB" +
                "Iz_tu9V6ETzgszMUFOFdoKxscc5JcNWgWRaayYDBy08VenbQggLsOd_BsJ8kVV2fwnIp4dGUmthqqjVkrGtl1OKCYX" +
                "5_wb8D6mCByPQ_BsXIMEJqvQYJp8bSZ0Bp3NUvY7EBwNvM1gfMiOw_pwcXoglaZNgzWLi_VBzXIY9lcM4qjigOlj9J" +
                "yfbYRGPkTJ5Gj4Taj57OC-wIVoeofByZ5tLATYBKFPwjA6SlRhI8j4EiKN\",\"priv\":\"Ru9DwxiJ7BdWBh82FsXaAP" +
                "PR4s5MZoadKL9y2wGmino\"}",
            flattenedJson = "{\"protected\":\"eyJhbGciOiJIUEtFLTEwIiwia2lkIjoiRWtJY1hMTThka1hRWDZtenJ4WVdOQlk4bG5kQTVIM0gt" +
                "djhUZmlTRExmSSJ9\",\"aad\":\"VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc\",\"encrypted_key\":\"PqSkdKSW75F" +
                "L3sRXdax8xJP8rcRgzVg3pvPe5diLa2U7Zq5rklP-pVqcS_4YmoS132XKT-AFp3Ft2qcWu10h2vvFSoCLH1-6IKIIE" +
                "8xYHe8zFg09mgOcLhevHKPnQ2d6KscghZLUJjeN3KmFRS8Px2QmnttXHl_aCkcWC8ztu70fHA0fR9miNtjeP92J69a" +
                "XXBjzqYvPn7ZIapiYUXTQaLvMQNiMOwMv7g5DYY7mFTBh9nWyPmxv-WrOKGsd9-Bo_farLI64EIgkAogMKA7Xda6v1" +
                "gCu6ne6nQoP3Q9YLENSDkfgBbj0FBbAehOLOEGkkhCB9qX0FvicV98CBXwI_42bYar3v-My_g5-elG5v6OqdMB4foD" +
                "8cwo1QG4YB7jHwqrRBHp8Je5lWIHhIUjmwrKNM7_kwp9phQ4Ix7SUX8nEIhXAwwaNmlEzcxm5VdGlts1SPtqtOfRmm" +
                "RSpwJVArA50tURKaMsrpx8rLJKkJEpyUWm_4O_1U-7fQXCfURH0LVPPePi7wg-AYizp5zAGJPTZSBqM89imBiC-a0j" +
                "eyPJBgm-ZDD-kD2_Q5JnTUMWTm3v0oPp0gYW3eO-rCjLebcHq9XQInKq_wgm3ccCkjuWvsHUyWsw6gQDEqljNSCyWI" +
                "HS4RJospOwuJ1ruw1sY0mVzvpK9q7AMFJ7_8WRAgKe6pokSQ-3J-stoVjNaT8T9cW8zbm1_2y5epgDzPlI1UFVXWG3" +
                "U6VB7fQAiL5w7HUgTB-2GQMxRURz951l0jLvi7SkZGFag8F3BBrH_H_x9kt9aVj6QFuQHK-gCK5OAbgeGNLlEuG4aV" +
                "Gz6EHvc58gXr7AsXr_aSscewPPSNy06kQnh8Q1xJIuxvybQANSKUk79ueUzoOPBL0Inkyoym-nAI25gpM1cDFUzbmO" +
                "jrWOaSLHz8CojJckAzuh25IROCzHhMNSa-y6_mFt2htSFUQAMrZ6Rx3kq4KK2MlK61VLVYKUHmvMA8SuiYCgQVdKzo" +
                "G2sYvPjQLFE4eNKaPXA6wmrOheu_-0pLB4ysflgpCkEH3hW7xuNbMGgkkg95ljQ5xJCSl3YtGyCKYAyU4wgLX5t8oj" +
                "nke8eCyaS0Pz70dr5j5viS3s0CzNh37gAEq-ez9_TeW43aUBHp4raYtb-oedm7lGl0FuhgCU0DkzC9pH30gL7SRXM1" +
                "7eLGO9PBG2hwMjtb2oKYScDiObG_16sFSOI2_jhWjv7qfz7IFX3Jr91MfIB8foQPBgfy0TFPGjoOb41uquC5f2qJYI" +
                "Dkne66XA0cvxrSfQ3070a4DeNrT0l7q6BIR-CbX186OxuCB5r790vyQAT5WyXf9OXkC9woysfEf0WkHvEme9-LQTeZ" +
                "Jp_ZRXaJSbOJZslF80NaTY4t4IPfHDDchntXHyvttJMJSlaJMKjXYOyQOr2JqIDJ-95aoDQdg7Up8jR4MpAL9pbmbh" +
                "_7AmNVGjN9S0u2aszJfUDNqg1LL1CD9WqDg6DqHUWkVv0XZ20tf1fcOkDuc9EHPjyyjNZ7kTsrRHqp49vsRayY6jkK" +
                "JPndLtZQTGiiKsdZEavlGo5XiBeNrr0OWY-YheDQMHxK2aQH0GxQbigqriclmQiaaKn3LTv7MtkdSo-8QaZBgO6tF6" +
                "0i0gKtrPNkHcyYQicvZj_RIZGh0-VfA_GutRs9ozqSzajcbmjoZl50rsLK5MUOXHGztEi2hd-z9rF62YpYLlpnF7dS" +
                "lsc11LlSuxEjiorshM5F3EqolNsnjHCEA2XywYfgYE7cDHD07cvjCC_Fj7mlWSFhE4pyX-jOEtSAD9c-iEUSVXcScj" +
                "eApwg9_c7hYC3njVQtvkI7qh7bA8w_fgMiwrqq25EJEw3pw1z59uoEhB5txVzzyfZiv9xvm3S1sYMC_UL55nCad2Kw" +
                "jaEavl2NGua6WBbHlIUQ2EhwmwzCUWvvbk53c6WoJtsEWP2h6CNN5y1mi9_7HSrIU6KVQXC32jUsQ542Xv_eVzGz6u" +
                "axRsBK-QE7CovOhUpFHR9lf4gmJaox5GwhImq6besAmBy6g-3PwpwxpYAXP3qRefX9jngLfJXc25eQvpwmNjKQMnoH" +
                "rs9C1pZGFsE1r99wKUcahH7bIvQDk4GKFcL4eoUqlij1RlP16c2G1LImEWOBXWoqubqVqfU6OvH8NjqYKc7deIHGfr" +
                "pu9fQCy0l9En-bLXwCAFklKXjeVmmvEilbaucHuvznrgZYexz\",\"ciphertext\":\"9kfFny-tTRwymjXj75P84eWOb" +
                "nYaSy3BpPcM4Duh-TMYi2ZjKUDogtdcCwN92Whe-O8RCBcEy31EMcair8LuViyVmB1MTe2EmjZAf-jAxy4VY5nKU41" +
                "dP3KB3TRNeN-6Yb8XmGa2jW7pFHab8lTz4_LiepU19MVN-J4L4aKrd0fHt87VQLHH6swyz-NdheA9cvVQWcV-cOaoh" +
                "0gfED9mekWhF3iLKVfTeJjs7R_ZbcmKnfx-rwcPcp0bfQlOwqpjygmjyC27i_WKX6VAzwf0onjH1mgWUU8VuND53Dz" +
                "SgjnMvc8QNhD3VoJyAM55LF-sb83nH_ShtyiQCVl5r66uZCXkbMMVgySw1EBsfmLJUZzuiZtr9U8ipA94iU9xM9zIP" +
                "w\"}",
            compact = "eyJhbGciOiJIUEtFLTEwIiwia2lkIjoiRWtJY1hMTThka1hRWDZtenJ4WVdOQlk4bG5kQTVIM0gtdjhUZmlTRExmSS" +
                "J9.TgRvKwbOBAKJZtbM4JyaUwIJsGbiSlIK6uOFlP3FBnmxJJ935SRazR62b4t7lxQiZwJZYrpPM6ebcgZ8n0lchZ0" +
                "7bKdCrEJwJMuogXnK96hBl92IriI0PzlPB5Hzz12dNmSFqX8nhOWTZ5aurXMaGoU56MUDxzRMM9G_k6ryqYGsoGbJ-" +
                "KI5e2rG9UImwehwG8ObmgUy60-Z5Hv9DJNbs14SWtDybh5eUey3yNpSAjj0JuTd2Hh4EmWwsGYby9vpTz3BJ3rvAmB" +
                "hnZgfUibotSzdweb5DWFPcw7jQNNd2sg1HBLQq-A1R5ReZA6hfimNE96y5g35_4ZiADPHqoRJ7VM_stA4IOEirNixd" +
                "J46dhyaQ31s693cQ1TF_tUbrPaU-WNv9PRAWnXeXF5-T73scRKCOTR2qFz8lrrmm2Q4xyxy58xKfJcFJbo_gxgFLm9" +
                "TJa9vWsRN6lyzCHwL35bVjKCgMyBEiKAGAin3_GkIy_hBlKoAVBOfcTKEdR8nodzO6JYOfT5GbP_C67IsR_r8H4jDv" +
                "4QTP7rgbh0BVgpnSBnORR8ns1l5oQA9erEcAWSs47SYEc6NPDIWU714SpH40LuJxTYNqOqXpk6-Mz_apPGtN5GDObT" +
                "zAbLnwXRatv53gPtFORWWT5mXu6zMut_QgB5GElvQwWyaWG_MciQ6mDpLlnA3Uq-3Y5d-pkDvzmx1fD0-1VUk0W0qR" +
                "yGojH8fPgXXBzljzP45J_g-ZVZkvB4LDQIP-uiww0O1TpoZQQMfJcKg2rfKzpiT_AxZ8eP8H09Vh7CvdTGKKpeizHW" +
                "xIW-DhJFHLzjfgfT5Sf-BFb0P7SrIrJBqnlMNawy-41y-c0JIp3xp-ag_c3zrsZbN3pp2dfsWEjlF7rMbBBHBJ7vZR" +
                "9Uz2c4Nt-Mv62itoNBOW1foIZhut1ie-p-41ZI3F2WSNzZePj_gZnA_4xAQpAx4PPYut_QQ_cO27BY1X0UQ6TUSUys" +
                "QcCPw4D4-uza3roA0smzm8Gmw2Ejy5NQd8K4GPY3pXIs6qp_yVZpIBz7gM0YJx4rtTu_lrMBjDWgukq96PJA-dbuP3" +
                "uzTktl2kf2qEHaXaEvUqYX3Vaigh4yVwpFeBQEbXJc7RZ14pqkQuJXRI89PpJsxsr-yOVucir9Tuubv91UJuRPFFI5" +
                "GWP7qv5ZONTt9SeWvq6AyeS521VQVCxvQReRHGt7vj_UU7a9BEEhcQBL-nxD9uHq1u5p7ksGLV4uiMeSzn0SgthUTF" +
                "SosqpWi1J-vTrMrESINuwq89vZAHTID6VJ_Vgk0Ahx-3mrGOscjm_8slQJtlibPTrpAw3K7eEevFUERor2ItJmprKD" +
                "JQBVDIDhXCbTnACf7UsGr-va7Km3miy_iekhebmB3es8LSG48JG5nsyPdOOKfMRhVybgEqyRunfzmW2nC4-drZS3_m" +
                "3uUKIVAZVbiDYQjtM_vRFa8reO7H6_lOQMZS5ikE63KzPS9QwjcmsBuksXr1RhlMXO8tHGRZILAEVvxqo86pLWVZWP" +
                "crzsVmm5tMMGezykUKjRwh7En9Wy4L6DeYnlrN36DGNgsEHGdi1yry__pH3NkT_lRkyeaneNvKdDb5mtyig049XYxh" +
                "xmPMKwu5hHB5PGKGAhSGeyyoAjSik8djxq1kkDKIlnXNMsMGGfHsZPcaqAGwbuD5mg1IsEE-r3jRKTOlmjwUkTOQcd" +
                "wlq4X2NibI4Ul_1tI7ycZJlY6C7Cw6qOQTRdDfYOd1fEd1LsHRp_D3uThgBmB9OjDlImwER6S4_sQR7cF94twgO2Op" +
                "PRlk_5SIXDCoFQ25HPHZHm7PFcKFTf0wt186arqwiTrq0Tcm9IGunkYcNm6uTYzUqm-U94__IDUoN5FQcHyr_m4zpZ" +
                "RWSC1z17B3gSIC3kBqanfFjzM4zPN7IM2HZpcom7Ib4wIc82yiHuD4rof5M1DvUHNf2QJm3ec6Ma7b1aVcxmwJW_EH" +
                "k9DvjZmLy2RRC2xt6UA_uM3H1DdBpg1kHyv2oZnV0UiMvQdbisu4DO_qBgR-IWYxXlcQ5LQFlDA6WjzJjcjKD7Ngod" +
                "-W1so5J_64i8KbGpoR_P4MfIEGjRe8Y1KihkjLppWehZwoyD2UVzv2wi-sUTDcaRCM2tJn28asl8EyRW34FvCZNrRt" +
                "TabcZbH2xrz0EWxT9RQ8drbiFJqOHus7qMDitXKqXY8MuICyR5lu46zPw0UjvLe..XNUZgrnJGf8pQMiH49mqGqzfA" +
                "5MjcMUzpWBpFpLm7tF0qULkHgj6IkG8MLwnwSuRXXIxo0wvJdEozwKeVsXwokRa_V2kmUdKFeg3ger-9qw4fsz8AeA" +
                "SDxWDOsEzLX2MiJq6WXpVdJwQum76o8vLSE624ATEAz3aS-VXauyx1Fsn1wKhw5Yz9nIp9EHtpR6gE3-osNLIai6fP" +
                "zyoT9V05CDFaIuOvLXWRrggM3vYWicbdInOMCnCdTCj04WVt2yzwnm-ZJw3NkMeq9uV8XCyXrbPyGWgLdAgUW7v9Tc" +
                "FQWUAEh6dGs2JbgUJgC0qFopRJBtwwJJ2fGOnwyZ84gpQK-zBqnKp_kn-6jyjl9fPRfh2jPoK61Sy7gTDXV5Ceq55N" +
                "w.",
        ),
        // HPKE-10-KE
        PqAppendixAVector(
            alg = Algorithm.HPKE_10_KE,
            jwkJson = "{\"kty\":\"AKP\",\"alg\":\"HPKE-10-KE\",\"kid\":\"UVzPOxx3jthVCg56hBO353HIP_hObFaFrI-pf3maRr4\",\"pub\":" +
                "\"9ALOt9bAhXcL6nyuwPy-cqzMgPbADhIWe-g3IFA6fFUeidZ_SDun5zbISBE1i5YKT9STKCBYVlCUZlAo8lnMtbc73" +
                "bNy3DNkQvii6TptYNmPTXmwauN5qsUFM5ouqjFtwBhQTFkVR1i5YuOynqhC4fp5Z3lcEesDFRQxhwGJlNgxiNGWkNK" +
                "keWBVELxU4yUPHUt366Z5_8eFxGxpRALKxrfNamuU5zeokAxmLAsVKZkwfIISxQV6EgQ0JCgApfRXp1gaHWk_5hBrD" +
                "6WKlwagDFWO9npfrhFtHHNCm5U_FdTNheampphf0LJpdOLL2BGZWtqYn7xDuegxEJCBiWoBoEl4wpMcz4kqIDchWzT" +
                "AvaCLtXvB0FOYlKqGY_MosDMIfYRpfkxlTdKDxMxWC_YZdTQCW9aGZqu-gqw5RCmwkzUUxKrMW8lVWbRXHsGa1WQmM" +
                "TJlTLGGRnBP54YwisvJp3tRvzy3y-JXDadAxeK5u9UJIMZLvgmAs9cC3xt79YahZbo8FzIRCQIpUJsh7uC7VaG7f4K" +
                "zgDZSEIaIqMRKY7uTUvasmiZbtoBMU_GPrwZ0XmFNi3R5bua0ieBu0RWducQaqrlQAPYVfRkuFHkPsMmcFToVmQtq4" +
                "YlhE3hsSpdVIVs-PEGeKcciBDtJEIkJzxt2tsDPfagb7DlQQmqMsTg5d9K-2FYFUny6n3sXL3wdffoM2kG_XLwmpPE" +
                "RyxOi2uq_rYYazOHBWPxCdPg-bBkWy4uLOqp81vSHx0R-JpavAMEfs0dzLAFYo7a8BEpUcmNo4cciVsoOV7lUkqNsk" +
                "hXCtSeoSKw8zDxCo0ye1cMGNuogZnKNCPhGUSo9igeAcGqkHofMS3B4SJcnHYMMD0QJ7eDE_Hh0cMsT54aueuuJ8Pa" +
                "uLHuT4mokG1s2exZP3uaXG1BmPMtpARyCJTNax2Qd1OVqqxukummV33Ja8pdC2zULU_XATzZjBdiQZ6e3R3vLQgtH5" +
                "vpvnzBHvbRHAbKJdQS_szVihbeUxgEdGSwtcgHNQMMamedO3qmHYsRqc9lPo-W34_CUhyDHq6K8n0kgcxFBI-RmM_i" +
                "E8RIyfrulMyNPXdnJ1dJociljcSUyjpZIRgE5BCeS7sGp1ZJ6c8w7JhiSDEWTl2OUb9GsbXNLo6PMrIBWkgl_A5EpM" +
                "ipqwgLQPHTCTmIJF0usHcYnMtECT7U1dPQVKgSvNusaXldU5miARrvOn0osBnk_uzPBayCi8DU7chRXMnoMSQlhOme" +
                "NIwS6d9RM64HI0oAcwAAFkYyV-pMvqRuz4Ax-EWlHubrGDvbMWTwMNpZOhzNhwDIslaggOoqHqZMegozO4qkjcueLD" +
                "PBBZTamjdeShbkQfvcSRix_fdphv6sdnXyN7Umr9kxA_3dLS4m0AFuPBACn_Sohc-gLwRSHLueo3vut9VUbltNXTyQ" +
                "SHBzC_TgYVtCBPLKWlSvGhNw5eXiARYI659l2ObeD-8JQFjwN1fEcesBjfXWJKOhJoYbC2dUO6fLKolxt72UU5ZWcd" +
                "wYjq9W1WEO8z6C1s_QqaDOrKCtuLRCO03lcXLIkKHkwAaspTVw3nhB8_6kn1heCfjafA1lds2dx-4zBechsq2E7l6G" +
                "nobhnhUp0-HQXuGeTSiO4aamm0tou3-inXpNzuXsR6CYPG2q1RYAlgWoLJAMijgTMRNxtvGSPg1d52qxDXBQIpJOTS" +
                "cQf3fONnHBb5GZHTmiQ-BW9zyhPM5KUEoZ07nx_beEhzrtMX8VZOJe5swcdalMC8MejzOYvLhh7jdFYkeIbbgkxMBM" +
                "ZEkHHtfijFgC0T7qCLTkQAtXA6wKZLgjHwxsWDjsTDuuXglDFxxhv_dJNUXLD6XQe4vkDxnEI3xFBzVmoZ6VsRmwKd" +
                "ZVo3WylBShYO1h8YBaT8iARj8x6NekIPsaFFbs_KOhLR_ttA7ETiGCrn_U_E4UFjCqyGcZPEFvPc7YNcyMi60ujwIh" +
                "1pWQEIDG8I5qsZwMPRXY1MXY_ipyOVmE2sxUbhWGDrHgxl7Rm0swGBmY8JdBH_dZ7IqQUmpfcFmsztkfIoV36-la8U" +
                "mqjSN56xacvlWK6Wwj7RTcE5jkstUY_rBwX1kBU8IITnA8irT2vsR028wS2lsVFIVcmlGloIbCU6Oazzm3MujqBobb" +
                "HMKqXnv9Op437pCNlilyNtAXS_6ZEcLdUIe3wTTxAd5idwaPiZKy9o3KyjiWZ\",\"priv\":\"uSDPZnwwnLpJ18lwAGH" +
                "j75e-fGohW7zOWhAG-7DGLis\"}",
            flattenedJson = "{\"protected\":\"eyJhbGciOiJIUEtFLTEwLUtFIiwia2lkIjoiVVZ6UE94eDNqdGhWQ2c1NmhCTzM1M0hJUF9oT2JG" +
                "YUZySS1wZjNtYVJyNCIsImVuYyI6IkEyNTZHQ00iLCJlayI6Inp3aHhKWTNHNmlqSW82TDJCMk55b3lpT0JVY1FlVV" +
                "E0bTYtZlFVTHR2eGFHVDh5T0k2SWFsNUlaa2pxSnZIVlZ4NEgzY0cydXhxRFZ4dXVOQlotTjBuWW9PSnotQnJjTnh0" +
                "dnRUMHlldXo0dE44QmlIVm05R2dFNGtGR2JGTk1FeUNfbm1vbDZvY0xmY2NWMXJCUGxvQV8yZE1BVFpJNWJlWlFpTj" +
                "lKTmw2UWktSmdZbHlHTHlFX0NtZnhXWXhVRjBTVzlhS3NmaEpVUlJRVDVlb1FiMURNTm9sZi1EQlBlMkh2cWZxS25J" +
                "alU2T1JBb2ZSbThEdEJFOEFaTmZwRUJWTUZYTU9JcWFYVnV3OHdCWkhXVkRKQk5VOU1NSUtlUFBqRW1UT3F3QVFCZm" +
                "p1eC1ES1dYc0J4S2xmREFyYUV4UUtVUWI1LWVHSjk5RTRJLVFGd1dRSDdWYVFRRWgwQ1lXNkU4b3JFeXpzQXc0ZlIz" +
                "a2wzbGJyVmc0Z1R1NnNpX2lnaXZYV05EOUNXU3BXNy1FSzE2amlQQUtlaEQ1c2w2eUt5RnZLc3R3cUZVcWVidlBPb3" +
                "EyTDRaWGxnX2VGcTdnYjluSkV5eUFvT0NPSEVJRmViQlVFOHg0ODJLWXJuMTlsQlEwWGtEdmhXRjBIV1BYdFpWN05f" +
                "ZVBFX0J5dk5zMlpqY21uaHNJSm5ESUZHbHkxeGlZcVVvX1RPbkhzdjhXQzc1QmhZbmRGYkZsa2lKOGVZU21QU2hkNk" +
                "R5aGhzdnc0amR6MzN0TWUxdmlVUnI2VVB3TjFueUQ2OE9hWkl0OW5NQ2dERVJXaUZENmN2eWRZU0tUdVBqaXR0ODFW" +
                "X1JsYnItXzB6M0h4Z2F4dUNxWWhwR05GOEtoRENPUUdVc01OcURUQzdqeGZYejRiWUZxS2ZldGxrTWdsUVRtaEpmaG" +
                "dSUHpUNC15dzMxR3RWb3ZaRENGQmZ1N0dkRVVsM01zcVdCckI5aG9GdEpfdkI3V0liZ3lVblBhS1JqZ09SeFhkLTNm" +
                "QzF1bC1fS3RaWS04aDJRYmtsMlBibWc2NEtjNktQN0FRcVo4UHA4U1BTY1AyR1dWVUJjY2NZUHJ3ejJWVzhLSXRBRF" +
                "hhb0ltSkZJN05OX2xzM3V1RnA5SnhkcjBpQmJhV1RrbjNUa2lLanNxVmVBd3ViMktqZWRhcGNYT1BkNzhCeGVXdFJx" +
                "cHVPVUJHU1hyVEVjYkJLdUxaS0ROOWtPV3RZRVJ4VThlZzU4QWJqWkN3UE82aDJNN1VDNlRhMTlWQXdLcXZNQ3ZFNX" +
                "hyNTl6bmlzY3I5cmhfUzRFU0RtZVlSd0U3ODVUNmRnVTdWSV8wdGg0NjJETDhxVVQtNWs0dlloVW9xbDZRUkg2SWdL" +
                "NGtKb2FKLUFoTEpkclFiRnczaU1KcUF3b0ZRbzF5MHduelVOUk9nU3hrSVJsd2ZaZnM5aDg3aTVWRzhkQW1Yam50Zn" +
                "ZMbXU2WWd0Q3FsdlpQOWFpQ09jbHlPMnp0MlpZdmhqdVJuT24wb0ZTVF9YNEdfZFlQSl9nbURLWFJlLXhDb19peV82" +
                "eERVYmhfVExHc3EwNkpIOHFBU3p6UWZRX1VONEVLN3FreEQ0S0lqaGQxQXZlX0NDNGtUWTF2UE9MR1NMX3NsYU9EdV" +
                "BGbjM1d3pwU1Q3LUF1blRBdGZwbFBTNl84bXpjUGtudmZ1VUg5b1BMTVp0RVk5UFlSNVBDdmh4ejF2WlVPaHAzdjFI" +
                "X3B6N1gxTFQ3UWw4OHU2OEhOOF9VYUdiMHpna2ViNGVOSW9ZZFdDdEFncDl4SUVwemJDSTU5UzZzTnN6UkZWQnVOOE" +
                "NLZm9jeDM3dE83Z2Rzd25fMkFyQUpsTTN1TTZXM2hVTHFKSFl1TmRCa0cxTXphVjktZThuMUduUk5rVGFycEIzeUIy" +
                "d24zdi1ScDdmSzBBczJfSmFWdDFReFkwTTlDWWZsbV9BYVlyRnBXMzcxb2pGTFlhZ2pLdXR5YzhyWENReElfWDBnVU" +
                "gzSVBFc016ZGcwSm5zY08zN2dQLUVWc1kwYlU3bnVSanZWdE43Z0NtN2JYNTlnQ2FzZ0pRaTdBNU9DaDA1N2gtSnZM" +
                "VjllaGJnX1Fxb3h5VFJIQURGaGpXQ3o3aGt2Nk9tTE9TWVRjUFFwRUJBcE10NkpLSVpYNktFRkhCTEI4RTZsSjRyYU" +
                "9VQTlLRDU3akxpQmdZNGlXall5clg5QkZhNFFteXJsZV9uaFh4aG9qZ3EwbVVGb0VKVURFQlZYSGFUTnhBQ3c1T2lJ" +
                "UmpuMVItdThqakppVm9rYnhEa3pxdTBqVzFsX29xUW9WdVVRN2QzNWU4TndfcWppQzdMNDBfUUdDTGJUMlRxdWJzR1" +
                "VMNF84bDYxeUVHdFFVWEpzTnpNUVpwblI1V0xmMGhXUjhjeXdiM1poZExQeHVjVEZXYzhZWG9zRHp0MEM3UUs1Mjcy" +
                "X2l6djdwb2pkWWdSY3k2MlNTS0RqYXBwTG9NbFlMWjVqS0g1bXlETlI5a1hiTktIWDcyajlYQURGTVhiRV8wZko1bk" +
                "ljbTJ0VHlLT3FxSmdvR1ZqUnZlTE1YNUZQdVRST19iQVUybFlWdXhBZXUtM0tuVzJ3dTROUHRIbjNPWHUtM0NMbFZQ" +
                "SjczR0s3aXRmXzlhTjVzdmduVnFOd20yX2lXc1NndlJldThiY1JHRms4NU0zRGJHVXdlN0ozYXFYQ3Q3aV9KdVdRU0" +
                "JiWE1ieTRSSFFTbVpxSFBqV1ZERWQxaTBHWjJZV0EzaWlYY0U2a3FTUGRmWE5BVF9SUEpocFRjUTJrbWFrOTV4NVMt" +
                "MVdvSjJXQ0NWdWEyODVnNFZaQ0x2Wmd1QjNESzJRUGVQRGRkdHoxOVVaVGdvWmpZdjA0V0hwTXhLN0lyZ3llS1IwV0" +
                "1FbjdjWDBiQ0Q4OTJjeE5FZXRhYmJNZFlYQ2tEcyJ9\",\"aad\":\"VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc\",\"i" +
                "v\":\"QhIHZiO-gUr7ZkJU\",\"ciphertext\":\"9ct3eSqXU0voatHvMht3bpOxfTEsFNcxgPHqJykMbQYsRzdgD5wN4K" +
                "pdUZ8OzxwI65OB6ifP3ekDEwqOybu8W8jlPlW-5O_Rpn7anpoYDKDw_Na6_gEIsdJi89L_9N_3gh8v4dM8n4feY_jV" +
                "muWf2JLNrLuIaghtginwHzVeSctFF_anTP6toPOAql9Nm2v4UYJlNoi56oN4jZKYSZoQq8l4Bhiw2I7IlU33_bhUOu" +
                "7U8AcaEJ3bemHgGY9grjv9E7zVk6VSsWx2kdmCMHc7uPHoT0akt-pzUBmbmJXq86z5BrWdfwPi-Z1IZ_h86rShfB3h" +
                "F8FKjCQrpQCCiAO3gWO6UBa_Uyse4ma0K5uqBQol\",\"tag\":\"H9VOy57gURPVe2hxW6pq0Q\",\"encrypted_key\":\"" +
                "FF9SOzjoJxyoocqLxl7zsPeX7982LMT7kDpWdliwzPAQh4sWKE_8VGvncRwTGS41\"}",
            compact = "eyJhbGciOiJIUEtFLTEwLUtFIiwia2lkIjoiVVZ6UE94eDNqdGhWQ2c1NmhCTzM1M0hJUF9oT2JGYUZySS1wZjNtYV" +
                "JyNCIsImVuYyI6IkEyNTZHQ00iLCJlayI6IlJwUUVpeUtraTdNOThVaVlGZlNQNG4yZEJ2WEdISUhGSXhXWXZ0U3JI" +
                "cjA3V3c3SG1lWnJ3T2k3a1FJVi1PcDFtRzhqVHpmRTV2UEVzeDFfVmlhZVp6a2ZlVENzbkUwbXlBSlBEZkZkLVljRj" +
                "hBamF2YktvWktiTEJrYUNrRjc0bkF0TlNyWVNuWWdlQXBuWFVRVF9ObTJ1QVZhaUE4al9sYV9SS1ZNUm81ak1vcUpx" +
                "UW5RQ3BIRTlQcVEybEV3MjR6b3pBQ3l4dEtwZWwtSWROckZYaTQ1NnRldC0wa2R0TElUMFc0aTFjNUl0MnRvMElUbV" +
                "BxdHYxSnpPRDV5ZFdDVU9Jb1puSXlKVndFVzl1cVZvSF85LUo0SUJnY25VZ0J2SHdJMFFJX3Q3aS03TnJBOGxsamd3" +
                "UVZ0VUZNVUs5RHV6aFZ4OExmTnJLenRFTHlyRHM2Z3c5ZkpZeVVneEVJRHYwc0JPQnBxM2wybmtCUzZhN2E4eEU2TE" +
                "x0MEhJTDl6eWJGaFBzcVFVdmt5U2hCZ2EtNnJvY3k0NE1uMnpDcGx1MVFjSjFWOG9raXhLYk1sRGVZR3gwd1U2akVu" +
                "aWtfWnBJYWE5aHdoZW1qbzR2MnBieE41MGFPNmk0VklWVDhCckxlSXNKM2F5NVZSUE55UmZlOTRGUUN2cG9hdmZKNT" +
                "dheXhrRlVaZFNrX0h1RG9MaDItMHBsbzJrMkpzbVdsLTJseXVET0hueC05R1BPMC12NVVhNUNMT2pFSzVYN3N3SEQw" +
                "a0tUbkc1VjZOSG5NYkNmRVc0RWZ0S2dPYWJ3UGJnelJiRS1tc2t4Nmk4RnZnYVZidXBKU2VkdDF3Zkx1dEt2ZzMtST" +
                "RrVDhuSERMZ3JpYjNyeERMSGYxM05CR0hJTThzVldNTjVYaXhUcVdQSVA3VFdnY01jY3RPMXNTbjJLUFJuTFFFS1Bn" +
                "NVNEMExIS0otTVdOTEJZSWY4RV96eWNLTjlUbXQxRWwxR1dsREJueE1aNTF5ckwwaDZxUmlmLXZBWFowNGs2a2NQbU" +
                "NULWRsUGp1YVhCRjNCeU5WME5hWjdqRmRJaE1TNnBhUVJlVlZCVWlUYXltTlhDZk5GN081VmZiM2JUWjhKLWVUTkp2" +
                "YS1MUjd6eFBYd1ZLNW9YLUpMRFNTaWd6VTJFRU1jLWpPNmFCYm9CME11QldHMGt0UEc2WDdWVEY3NWN5eFNEQTFCUk" +
                "hWbm00R25Sb0hvYWd6Yl9FX3RhZWdiTkJUR0w3cUFvMWFEY0NiYlhKbDV2TDJnZzJDWmoxSWZVaTE5S21SNm1yd3lP" +
                "SXVwblVTMFlKVTZTX0NxTTQ4azQyN3JMV2FDTjBWOUFfV2ItOHFidVR0Nm1kaVliN3dDblA2SHVJTE5rUDJyZGZ4NV" +
                "Ntb0VjX3FiZ2NYa0FuY0JEVkNhV2ZnNnZsdnVFZWlqdFlEdm10MU5SOEF3d25Ed2pNOHM2TnBWdnptakx3Z05GSVdO" +
                "ZmFFQU9zZlphN2dXaW45OS1sZ2xOZ1R0ZnJJc3lEUDR5TlU1MUNxX2RSQmVwNENCZU1VRXZkandMcWNBS2lkaDc1bn" +
                "lJdEtqYmpkUF9XT2x0RjZ1aUJ3VzJNOFBCc3Uxb2t5SVNrYXMtN1pLUTlkRDlwM2ZYaGZwUko5cFRfUHQtMndKb2E2" +
                "cjAxVFpIajFwcTFqR3JWTGVXRmV0N19QM0lnVUFNaUdBOHV6bE9DSzgyZktIOXV3ajVCM0RzMmJyNWI1S1FWaHRQRT" +
                "FJN2duV05CNURjdVFqS04tNnlyMDZKTzJzSGcwemRZal9fT1RHS1NBN0RhdXRqaWREMHpkUmdpWUpITDNaNGNMLWo2" +
                "b2IyS2l5TjFJRDd5T3JkdUZONGRpNjVjMTZTQV9kOFZlVE9jdmp4RnVjck4yNVlmUC1zNzhhYXZ4OXk3WVRkSFRkd0" +
                "kwUkhMZUN3R1M2S0tva0taOFVaZnh2dEZyei1wY19YSWM0cTctU0U3OUR6eDlwdlQtUFBEbnFQTDlrU3hJTE01cGRJ" +
                "M0V4WlU1ckNfZEtjY0VQS2xVcFF3cW9RcllHbUw1TXluX1Q1TkFUTTZiR29PYXJZS2d6TEZ5MHRnSjh4MWRTRkZXUl" +
                "96WjduNThET3ZBeDZzbko4ZmtQc19SUFU4Q1diQVZ6VkFraGNBUk5lazA3ZzBQX0Rxa2Z1WTdfaXNJX3VzQl9UdHpW" +
                "R1I1OFZWSlp3Rm94Qmwwb3JVR1lYaUl4aE9SMV80OUphWnNaUEVrT2d4d0ZwVzNHdWtfM0tWWWFtQ1lLcy1HTEdfcj" +
                "NLSWV3RHZkYWZEcDhhNVZFOFZEaGZTVFRPdTRTMTR5aFNYLWczU2ZTbnpsTzFpaGJpcHJBZVZSdGNKTDR5WFZpdk54" +
                "YTRRTmtJRTRUTFhjVHhhakhxbnRvalU4cW9kMjZzVXdxcERldXRoM0F1N0xjek1ybkx2NEM3V19UcDc1MDNaaXJDRD" +
                "RIRlZLMl9BWmppek1PcVJnOWtMSUdyenI5VVR4bE1kNkQxQTlBeGdFT01aUFRuenRFelhZbGdwWGtXZHNITHJ1ZWxv" +
                "dXlXV0ZKMXg0dWkzdGNFcjZVeU9XZkVrZmYydXk5QnpHd0ZBVURnQUYtVG9KV1ltZlF3NnRBVExLNkpyV0FiTUVFNm" +
                "1mT2g3MWIyUUYzTnc2RzlnVWw0X0RNeTJ2RnVEMTR5am1aclpZelZzdXhTblYzd1pVODBZRm1qemhvMk1OT2x6bk9J" +
                "c0xWUFV5QzdhR1JaSXJTLVUyY0t5b1NjSUVET2lqMkwwQnZVTS1BZTU0TDRpWVBWUk5DNm1qdEVsc25SejdISXVsMl" +
                "Zaa0pQbTlYcnd6akkxUlBnMmRrbDY4ckN3OE1LNUZ2VXh3cF9sZHhXZ2VmR3ltZUhDTGtha25HMWVqWUg5OEFMQWFH" +
                "aFlYZFlzNFBPNmpqQkltMlBiTCJ9.jkEPj7ylMwa9yBW_p-Cjjn_Mjdje7sTgrAajsy-VSxV8RuploiqxqxD-V12m3" +
                "Jwr.6S0_LInPwcyTMCYE.4fSopMO3uXyReYk7XqATTKmzi7mRBR_GVqKPVMWJ1ScMOzcsjnvpX1pgWKuERYY457AoQ" +
                "bzxBmHYYvuTmXR5LZQ3GT2uYKC-NcsnNRx0q25fCR_R7N1ttksFWZ7fIrdFVnItd2AiQKk8yoddSRh35hVj3g2BNyg" +
                "dA2DI55I9A0mJsx4ofxX03rPbK1MB-X8Vz75ktqAWLzLVwgzT6wFSbFH3e1B9BLB4WFlsEdO_MIycd76LKoaUS63DF" +
                "ZnJJW-cAwtYueAohxwXDj2PNYVIpEYR0zDdNlkN07SALNwsZr8CdBS5ow3nUiTrtcHcFtFgPvN-nHVPjijsFlhXYRm" +
                "wjHeg58Qg8oOKF_0oJHnQqhi7.ZXV1oGmydREjiXVQtEpUFg",
        ),
        // HPKE-12
        PqAppendixAVector(
            alg = Algorithm.HPKE_12,
            jwkJson = "{\"kty\":\"AKP\",\"alg\":\"HPKE-12\",\"kid\":\"jw8GWrYDUzjH0aZRXlCtcokQwI4elPLJKKulziQwsB4\",\"pub\":\"2d" +
                "mLwuO_9-eptid4KThePBhKHFBdOwVPc8lNjbeSGLOmFdmzR3yD_-ZucZgrSHqacNVD_oES2ZCS9CEeFQyNgYQxrBRb" +
                "1gQ8JYC9PmiNFWdbN-eixSaWsYaLTwekCiucwOhsSwSusRgMt0Ii2DyKl6m2J1fDgDCCevVhe8II0Axm2JaJZaNgft" +
                "U9pLE8QwAKY9tfotx3wzQRXdE61rmcEQOfIQiJr6TG-YSl_cERxbsJFryH1gmugWkjcFOje9NSiZfLa2mi_0s6MHpk" +
                "AQhxm2EVaCfHM8fMsCpkBqKOgPTKkCGTG0A6RnKgA7SclXi8P8kJupx46Km3ueR6KEGF2RtBt6SmFkceujZ3oWt7To" +
                "qtc1SBjFONk0GRuZABZisiUhqXM9I_T7yagLhdQqOvsrIVllCfFOFHiJhPFEPLOAMyQUrCj7d1V8h-crAhypiQYQFF" +
                "qSq309oeRqYGVHyPLEe5m_lvfxfFMSitRcFrmchO2ORCbZQTm-tioyslu6UNDwYWarR0UmgJIPlfNLJ98XNO5LO3fj" +
                "iz84hHC0nLnOqmD_O4kWEDXkBCPWs_mzomlZKncZdiQDGXsucMUUhs-ySo_aqslswumfk45GsP_pUj51ROcVqgjzCS" +
                "ydtkaKN2nkolubGv4mvNAacz99oLKLzDbqAIqoRTAbGAJVywNpBuzFw_2gGiqSidtrUmCJcuaihnoAB-dlpCLgcNUT" +
                "ATJ1RtClSbXpGW9XJQ9cQ003UwfVIp8owxEsFqgkHEjRsDjJJ9sikq9AaSzoJ6q-mQSRcycAaM-OdwaohFsrEEtVRZ" +
                "07C8UahelEMmZ2qtEMEHpkEBiNAQ95l6mBjLFdXGKoOvBIu9oshYa3G_raBO4rg6F4kKkhO0h0u7usKC8mWQedfJ3W" +
                "tAmpiNwNJxCdRRjtdigjoVbRMkImVvJhaaI2KRQ3AYneWcAbRra3aY3SkKjkMhPZp2NVqyd3XDUNAiFgHDOfvJMFOk" +
                "z-VgWTlfMze2z8w3wPUtZpjH4bQUtXslmVxUGwi1_Du6qHyin9xPO8Sv6eNKqthW9YwYiBjE79AHNJYx7nQ63IM9G9" +
                "RtF3GbWQtP9kye16Who5sZi9k-9BhOxwwXLeiqHOwPRFMGyQE5ySd9hOUSaNGajVWZytWOmpt8RSrLnXY4moxAKZEG" +
                "fhIFYIOVRImjtLGeEBZfRyVSYwfPLJnH5SDBBimoltw1Uhx3HQBOd6FmuGsRViYu_UfKDxKscAgJB0FYS6FyoKxIek" +
                "nPHpowlJdJdbpMF9QIF2mNynddFEfGJHYldfBxyHQCIJaWxHwFTfYxeiKrtucnrCmm2wBWI3wntUUrC5d1vGmLI_q6" +
                "Vcd5sXiVm5ZvENddrPeInGaLYUgj6Nl5HiMhXjp7t2lLMRNNtkoomRx0UgwsgQJx6LEC6_s0G6E4nXe52UVdkfsQzK" +
                "pB7dmaxSkWWGupmgdBcXpyX9yqYDqZiFyu3pbHo7VEAC0Lp1Oya1pCP6kONJZuDGRscQrObIuBmZwzj4B_CwSeu6Zn" +
                "J4QYCR374LlG4VHMX9hIw7S-tp1j0QZb3ojmna67QydOt-M\",\"priv\":\"oNrZa1bdAQtxbp26w5mcZgzw7fKR0WxEb" +
                "pRhVH5tcPRQxzIk3Iiqt6p9Fn88pjYoaUmmlaNymuTk_ws1WgWd2g\"}",
            flattenedJson = "{\"protected\":\"eyJhbGciOiJIUEtFLTEyIiwia2lkIjoianc4R1dyWURVempIMGFaUlhsQ3Rjb2tRd0k0ZWxQTEpL" +
                "S3VsemlRd3NCNCJ9\",\"aad\":\"VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc\",\"encrypted_key\":\"sq1TmK2Oa6_" +
                "P7yp6eYYDAzYv1biKXQ9fO2zORNkdFAFOnTZTKN4MvaESlHx-Bx75d9enCHMhkYtrGgvfpjTCH-XmrRp-UexBp2mKV" +
                "o1C3LFOBZInoESOf33-1BhbM2X3M2j-mhm7i4VGIO60UrHeSaZgH2mAqSZgkHHP6y5WiPutwnAAdP_SlpswWEZDPvw" +
                "zvCNI-pvSaqW1rzUe8iDGHycTkpv6V1mKUaXIhaETVmNQFRXZIvkQDf6cVatOtkiBCsHLFUNpaSUjXJdwJBdDsqjbf" +
                "a_TFJaqgy3vtOiRYOBtKDlaUWcI1osJXSCpkOfXB8halKlq42khbFf7nbDon4H0EJSGoKHvUw0LG8zVlPzw8_DYs9X" +
                "iYTpWAYeAX-mkJmX1FH8H8IgYR6APRsAzwagCGIUlCIbY6TKSRAENxAS1fy19XVpne8ouZQ8lWVKIm9bqgRcin7T5l" +
                "YQiG3lkGdqlN54LndxCWQWfC6fX66UDH1rGtF09PC7i30NcyuteFBaVXPoSluaKYKOwFiQIxtL9MEVGEWazgJEdxvg" +
                "oiZnCQCF5RqinqYbFrKtgej-4Adck_uz6H4G2l35EGc8BfUhYOc_ddqs2nJcF6JPjj29ASvYZl4MjWpR11YEQPEXlS" +
                "IK9aLIXgujxai7FJL_nhqSFm5AiAp3Bdszp_146vMoPaV3P7d1C_WgLS8i5i_2qmzXn5KorN00g6Cd36VdRGQHftpr" +
                "1X6vvQit7eLKf4jqQ2DITcXGJPqi4oZn0FHlQoTfBegmDnosVyaoYyrSPglCMBM7XtvjefhVTSsz7oQHclYUtfGnCs" +
                "PUh06nVJ51PdZA2SX20md97TH6RPq4dnn2GIebn3Hzc1JjuDkrkfRf_2NNdTHyv03IXGXjygigb6w2BRDYu_oPSLyD" +
                "J9MBvJAJv_f9JFOlqEiYD9LFwR_3rEJAvQkEL6xA9DOF_3urdOrYwMAZ-Up1AqBxUzMJ8WVkbElwQKMe7o4gZ_AHV2" +
                "7NSWf78kjGVNsCQoNMSGtrvx3eojYcfK3mFJUUBjnognrn23Dq5_mR2s64XdLcL5nJY0D5pulB90x094S04rb_6wO9" +
                "OpfmdRlRbuh0O5LpNlmLYPpa_BZtwNwtmCNKsxRW-BrpOy_kfOxpl2UaewqWjEIBvoIKqThfkqx9GiMEhCQTUKZR8c" +
                "ejvbWRWtVgJxJLTA0IW3QyMU8_Gi9MXMG7NOrE0OspkRe_gAexc8sGO9O58qYbfSuqlTR7GHkLaUczi7yejtYYGzja" +
                "stPKFMYHOHsBYau2FgF6eNrFWVeE-bkNWrgs4sZycpIJEYktDvvODRZHG-7TpFbLRyAOCcqBoQXnWcCMzjMmmecRi7" +
                "yZepjAaslZuF7hGRGCMivDUVNQIEytC-nigKVoi6Ya0pZ3yC4aVBFPPitRFKK15ktdh8T-g8Lk04_faM3LoZMCnLgU" +
                "\",\"ciphertext\":\"opqe-7Y8RSKoR6OAbqm0n0GuRQa0oLttHqH6RXRDR2dqgnn1P9a5tpqnUAalwkyT9UUkvi5CPp" +
                "ZkFk-2rw9THiUMRNhP9TWcqmLF4iC9pzFJZWflW0AsjTDU9SKe8JFFUgcLejw2v_pyRDcPB2zvMQxxlLfsXXggtntq" +
                "T4DCPBI3rBMfTt_V6RDEWKLFSseOF54zdIw6z-aBnhEOB5OW4seXHvCSVmdrH5B_vimGVciBZW86e2xwix0PAIqg0C" +
                "nFHMqarOLADeWfj2bBwUI1FtXi0YxwXOQEy-5hRch76wuQ01gQWUdqLd-PPxfUWkGJukZ4XWifc0p6ho0SSLgkFERv" +
                "pugQTqyi7G8fHlQMSjSIkRcVFXyDBwXQUG7BhMTnrA\"}",
            compact = "eyJhbGciOiJIUEtFLTEyIiwia2lkIjoianc4R1dyWURVempIMGFaUlhsQ3Rjb2tRd0k0ZWxQTEpLS3VsemlRd3NCNC" +
                "J9.e69-F0C9xtPkza2EzcpZJD7ogDwzuZmdPqg9L0J5M_vuPm9F-3FFfLPpiqKINn2bozlj80Tfia3tBHpC7PUyVJi" +
                "Xsyh417ZdMgim_DG8Na_wG7A_j-H8vpXrW7EEsW0wqYohkGJwi6eSq0Vbd4tDPeWCL7rRDeMmseRPUkzhmTKmhx9T_" +
                "jSgI0M4D0UHeXPud1eUAavFZS8xiAdADoiJFxtnS67s8tNobg63099O2ZAciOvfTZucqwSWPwqL8GBh5ieHizVnk8Y" +
                "vPSqByJ-rjdezRU_GghZ6F8Mk2PqzuMARVUR-QknbFqQO9rHYRMxTdEPBmGHfhpRJDgHxADLTgHuNNnrnAzTZgnsQC" +
                "9lljfnvqcwdDb5SYqcqEz4F3t9m5d_QiiFtrXUdZi6u581uuXLU4vrgiLC3aRvCNrcU-qY7NaBA2vO2nOCsdjRAotW" +
                "lYbFwYkX5tPXkqzj7_ZXiM0GR55koR_mnTV-_i574qJfry7w8J2yru-0DVCYtSAaXTNEwlwXSsyCQtRN19LrTixKpP" +
                "0U928m6DMrl6TJ5IJ56sn9BVrQI6Q1aoogWZDfH-KQT1sI6oRisMQNdV14SKawZbMjhbCn1mQFpGH8SCdCofOV1LQh" +
                "CKHwJ9jYZTKjLPjRX1bPauzHSDhFR70yr2xazK2Hx-tqwwllKyKkBvJIDRmg7r8IyjZ6sAKDR5J2zf6hIVLpEu3_j2" +
                "XQvo1KX4lxD0f5qXvBLE0R1n57dF45NE1Ij_nvVO-l-rQzE3SAQylQ6bRlRyXRrtGkdw6GLOuPyoQJZgR3PWNdxTSl" +
                "FSKzAOIzIVlgxo6Fot1EAYJsxttbrZ2sINh6Qkdh5Q-MUUPTdixdiwOLaCJIs9_dsF54uPbUPq3n6aTQve2xJ6Dkj4" +
                "wC5hOsaOejH705y7TLgiHaIBwOyfJd06LkVf8tgZea6q-3cQ9Jji0qDPr2bq3uXzTubHxn1a-FrsKvKHwW2ljifnyz" +
                "TYozxDUVDf51euk5Fn-mR-Ns0dalVNwVqlK-YYo3kIbhmLKHvSgXVB76T903qLVRqrQQWHO_w46g_lnT10Ta3SfZw3" +
                "u_2oBQ_dC--68_b1xDKOqLGvApXFRCl4-u4rOTMuVfZ6RT2_fNR67mOk71vG9fc-ZWn69myX4yfjco1ZcbsW0qb9ot" +
                "Y1auNDefmoXGK-j7oFknOpyjEQ5qXy5B17l5pYS_nqHKkgUznQm5UMUWydtF8W-Pb1rvfdHGSavTkdaZKUd4Uyq70y" +
                "lIzFFx1cK7Bi4KjJH7Q8Uhzpt4miATD6hEe-kc8iybdoSMJqe_QhIKJtngRrjkuDYNEGwcb-rZkn3KLh0juFkoOlmb" +
                "TPcHcLBKv_a4-PcB2CUAp8pJTf-uiJg6eZzsgyIvY_JQKgCnGfDqk9QXO2NlFyG_R6y9kaVw65YXAJSSni7bMBQbym" +
                "hExMgfBDqs9xTQ..OVegzSMbIG9TxaH4xHXD_8GemaeruyQ-pPV5jvUHwkUmcgV04TQkJ33oooQJApX4rh1B89AR8V" +
                "d3Fqtlb8gMfunbnSHE-iejZNRc9qVXzfyueskK8zMKFEydGRUI63BFZJLRXZIuZv_dmYqwc9nbJJOpqo9mU5jkdyHV" +
                "K3Hbbs4qzA7jbqx0wXFaifakYMprOptUKrTXtTBUAVvxyf6JldJLmKR6FjrElMxA0BPWKuPduhkz9JhOkwurJ_LfZq" +
                "x4c5tsjYYXbFTAM9PkGkkMPQuON3OP_WutBZEItOb5xtF2s6o6bwZ9URknWRL22oI0n8I6QlrjWNab_f8GIuBlxFiF" +
                "uUQH2NfzWFE_eiwjUHzCg9q5kz4MuDWizCy3NE-UCw.",
        ),
        // HPKE-12-KE
        PqAppendixAVector(
            alg = Algorithm.HPKE_12_KE,
            jwkJson = "{\"kty\":\"AKP\",\"alg\":\"HPKE-12-KE\",\"kid\":\"ogbSkvF4f3pRb1dWsBe1HpdXtfiRwZsYrhaxzxlWv_Q\",\"pub\":" +
                "\"HzogrJREUPAOuEVqa-DP_tVzOjIvQ3PBDwozMZK-LnQht_mjYEphugmVjFq2IsGfF9fK2TevQDQvnQKHoERnSFzP4" +
                "7aBxXBjCZAokdV_w6lI_jlrZLNmEncW7KyQpZVkrrdQArYLiRQxlkozD7FaXlUE6_yUCYFwOFinC0Vbf7tDqZwGord" +
                "ZoCwhXwdGzUqU5HPHlEdzVTl-NtGQdoY0N7E2ziYKq9C0E9QSstyYCBKqd_qWSDwmTBiJRqjNhXeTt4e6DEI2OxK25" +
                "KKxrfYd6kpHYFpZYCwtfGYF6jWWNjpSWVcXuDx0xLco8MgVk5cN72lvvVlg2fDBOLexGAwHlqenB5WiA8qxHYcJr9x" +
                "Ji8cFjCdpVoqmVbGxOUR_lAM1s_eoR6ME8-IAGZRluTxQk4bHOISjiCZZu7Se_dNFN4hNCOxcUnBdv3Rb5Eg7CNgYF" +
                "BZAh_QXVMGLiMGgaQV6Ifk4wCoxl4chmLVnqQsEjlsybTwzqziOLNkCgaJoorRvbpw-jAaUXbCtqwcBU8shpNhQ7li" +
                "SzXFOdwQaBVsKYwfQCTpskbVLLqOZKSjFu0PNv3TPYWDP6JUgFdh5T4SKYGILClVa0DpAResKomPG_XxyKWFFqUOhg" +
                "vxDZxmResssUORAt_hDsmN0GmRpcfrB8SQvXjmbmEdOVxsDl2PNw5zIovOZQJVtvsC4H_PI_kJ2hQydxYB28PkYuiM" +
                "iibpLfux6tZlPB-NWv7ck-GpZnZxrEZYbMeEbSLBmvAVLYVVVvYx6RcYRBnSRR0AfgJG8IJPKXEmcM8y72TsFF6zDi" +
                "QGsmfq1aEwUURJ7Pnl_kgBcZYWgw6Mn1VsC7sAjlvSnSfowW1yZSrCkwkcFzfkq2LGt5PY5xPPKBdwVaGC9HpOlbze" +
                "gPdnB4FcQaRPEHlevSsLE8thjHmiRdJsVFzYsoJSCMyBCnkMaLlJ7v8YyYskgJ7l6oWqCwycFjUN3RWG0btuwnyIba" +
                "HJQTcak0IBNABKZKEJTSXURTeGaYVk8HqdxXWIy0uE4nkoVZ0s1gBd9sGHKPOhEOtdsERxJZPsMhDaiLjGuuFMUEhP" +
                "E0DQeKrEomTcSwbWxPXwUJApUKsvEKBNoFcRGV-Y0OGEzJPSM4JtlQ7FBVPi55iZd9bd34qrCbkpFD-yixzCnnrBRd" +
                "3gsK0tyXidvjTtSNka48aBnI8lFKcvJzOWLxWNlugRN-erP-yOTwGoL5uKByHh2R3zKNHbPvRyvTVkDApMxmPOraye" +
                "SMphL5-G3P2FSs4qLCXy5rMsN8KKA91AqMdYwAXqsc3AbGlKE6Ik3M3NYK5BI_CsFSkZgUkw7XKugCoRtBtN9dVlu0" +
                "XaLmuIH6oIc__wXyBFMX6E9bNdESTwN6jGBGpyFVHt03QQxCxmWT1A7bxBeeAd1oHR6gxoqD1geCCAh_RqLBJyuk1Y" +
                "oIsy55EifLwyPLCQwkwSRh3t8qTWMIAYXL9N3ALuCCKhxfZJsmzW5kmeZcTJrTENiePs3ZBKalINDrKitOBfGolzOw" +
                "fluANQurHpgR7OYJfNVNxKrKqtkeiY0kJBpHnMssTekX2TQuKQ\",\"priv\":\"r5W6TvhlPnuzH-g2OggdYADlRWW7cc" +
                "GhUd2MADCdAFxZ1oCX1YANTcjXvEVSjYQ6cLYhHgkYPmCqLJkv9JuGlQ\"}",
            flattenedJson = "{\"protected\":\"eyJhbGciOiJIUEtFLTEyLUtFIiwia2lkIjoib2diU2t2RjRmM3BSYjFkV3NCZTFIcGRYdGZpUnda" +
                "c1lyaGF4enhsV3ZfUSIsImVuYyI6IkEyNTZHQ00iLCJlayI6InNqSzNodU9uV0ZUN1hDeXJSSFk2MFM2X2d1MU40SW" +
                "92QjdnUmZ3TkhBZlh0R2VwOW01Zy1fOHAtXzV5bV9RSUdvX05LNl9HVGxGbWpTSGdWdHhiUm42RC1xQkVMamxkdjR1" +
                "ZkZNWHlpbnhIUElvM2FWdlF0UVplNnotWHd0TGR5TlRuSE5KWldyY0FXLUVESjRMbHRlMEJSODJ1TlhhVjZSOTdhQk" +
                "lGZVM4TkdzOFNhMTFSVWJzb045ZDJwdVpQQ0lybzQ3d3lRTUxJSDBkUDZWd3NXOWd3OFprYmJIb2lFWXNYc1hleWhO" +
                "VUp0ZV9WM3c3U1liU2puNVZHOC1OM0JOODYwR1o1Y2phZWwzT0wycmhER2Vac3M2VWNpXzRhQi1tU29aUDN2ZGFBUj" +
                "BOeUZZNHJRT2FPVkRHWjg0c3lEQnpsdkVJdWpncnllUmpaSTV2b3psRTMxZmdFZFhjRnFQZzU3a2M5cElDaHFqSEI0" +
                "UTgzV3pwUGFRUWRQd3pBTmY3ak5XMUNOYjZhRHVkOHlWQjk1UGhNU2pmbHlTNzJMZG53VWdTYkdEeU1PRXNlOU0xOT" +
                "JtTkxqajJJblVIUWxUdXFpR01hVEQwVjBzenRtTXU1UXRlNEEzTFYyQ2VHcV9zZkVZNTluZDV1VGhSUGIzeW94WGpQ" +
                "VWRnRVYwZDJqYXpLQlZNU3EtQ0YzVnZ2UTItNjVpckI3Qldqd2ZzQVQ2dG85RmYwZG5vbld2ZFQ5cnJPdmh0dlFHT3" +
                "M4cWtrUE1OX1BCUjJFb1E3WTVsbGxheUh3ajRZRGRZdW92czVDSUhXRHJYbEs3UE9kZU0wZkEyZ1RONm9uNjVPQWRz" +
                "cHZwZWhsakRwTDdHdWs2dVhVUG1HXzUwSjRlWHdxbkR4ZEFRa1EyaElXUVktUl9wSFpueXNJcjFoeGNJaUVWcExaTV" +
                "FLRHVycXFOODd6RmZPMFhWbzlsVmp2eGx0ZkV2T0tHU0xvc2VvOGxwbjZuTmxrMXRfM3p0MWplUzR3YnlaemN6VEtp" +
                "eHd4Zkl3WGNzLVpUeGF4T19MWFZWY2VURUEzeGV3eVV4b1l4MnA4aDNvczJTRjB1ZDVwWHdKeXIyODVDQ0FicGNDc2" +
                "5Ma1JlbXFuSkYtV3dNdFFWdXctNmMzZFZHV1Y0a21saFVVMTloVUduSkl6aWNnVDB4MFhXSGkyeEdBa2tlalU4bjZD" +
                "MmtnblBKSWQyb0JMY2ltYzF6dzcxVFdMRXdGTl9ydU1vazFNUkFQc1BFZ2JCVG4yVW04Y292VzAyTWFGYW9kbUMwR1" +
                "VLUDE2c0ZKUUQwVi1USWVtR2VPS2p0bWJTR1c0bTZHeW0zdVltVVlNeHJYby1qTUJMYkxxTTVINUJLdjgxVmhaYXBD" +
                "U1p0OGktWkNTMU1xdk5VdXRlZlgxYWxSdDZ1QlYwdkVtM1Z3b2NYVkplaFVObWVDd1I5UEtVSTBkMFA2cG5YWjFYSz" +
                "RhS2ZMR1VfSzFhaURZOEZKZC1kQkZFRXVjc2ZMUnFzWTBzT0VHdmdkNkIwbDZTVVI0SlpzNFRfMTZwM0dsWVZnRWtB" +
                "LWw1WEszYU93TFZLM1ZPLW5NWi00WUMyaXZQOGNuZDJNYVRGcFlrcVgxZVRUMFFpTjBFc05CUm1RNDNtZHNqd0pwLW" +
                "RuR0dIWWo4ZExCWG9zYUpiTkNiQUwyTTdlbGM4cmIzdkV6alY3QVRCVlBzRmZJVENhVXZac2lOWjFoeWJIRGJIaGs2" +
                "bzBEc2ZZOUNKamZlVDlRRWlLamlFTTB2NTJpTkJBNzZzXzc0MktkNVlUZ3dtSU1Ud2sxOEdybUV3WGwtOF9Zalp3d2" +
                "1KSk5XdzNZY09kYURsbXFlbVpVMVZjNmx6Y1FacEpJWUM2Wk1iSmx2bGVocDhvSTNUdkpNLUdwLVdIVk96WTZxczBF" +
                "WlVvIn0\",\"aad\":\"VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc\",\"iv\":\"0nl1mu3QLNZhTMZ2\",\"ciphertext\":" +
                "\"GMIQ0AeAXSYshWUO2mK14kgZpaEVNX9iR4-khwuZIdjvZuHLIaV6LuuVC_m2dqCLUL2UsbbVCH-Xsyroy0_eEnEND" +
                "Y-b8j1lVIWK065z3ONMwlQI-Q_Agy3YKOZQdttsTnoH3eKLy_tTkl9SrdLJ4RYhFm_h8IvGIMVqn0jfoJxjUWS8jr8" +
                "FFGltHYrfJBqNtydJHF2vvXMUSXubdoow-_FkG8DWDClLkKIs_1GDHIkMnXQ3ROzRI4wNH5zdqYOXvnxbVZ9eeQFhp" +
                "dWZN_O-C0mK_pXsJm-vQSswpoU8fql55YbI8ljSy3TcmtyIPoLAV63uWVkQmIiIIbFMUQWJsqv4k5jw7EfCgm4QPiY" +
                "MDtL6\",\"tag\":\"6eK5vdz8D1Klac80UZ61Dg\",\"encrypted_key\":\"BvAkmT0cnwAim8X6efNitQN2OKhZ4UWlAzI" +
                "8rpQfglu6Tvc0XEdVHJQFAy4mEbHo\"}",
            compact = "eyJhbGciOiJIUEtFLTEyLUtFIiwia2lkIjoib2diU2t2RjRmM3BSYjFkV3NCZTFIcGRYdGZpUndac1lyaGF4enhsV3" +
                "ZfUSIsImVuYyI6IkEyNTZHQ00iLCJlayI6IjFpWWpQelVGQlBIdUQ4UWktMlZsMTYxbml3MjdKX1hvYUpaRVZ5U05z" +
                "WTZSTVd0a2FsTEFGa0pCWWZtRWFVMFVEQjB3bEJYN3owOHZjcWg0ckJJNTh5TFVDVF95WFdpQVN4Y2psR1BIbUhQa3" +
                "h6VEswaXgyd292cjVHWGY5VFIxaVQ5blY2WVB3NFV0V0pvY1FYQVJxZnJVaG1saXR0VDlrX0ZIZ1Q5OERBbTh6YnlS" +
                "MkdoajVGa1FZUWRUSHBQUUVNa0V1N2dhS211a192VHl3d1U3VTR3d1YyOFZubi1zelNkVk1mb090SkFXemtrYkp4az" +
                "lKOUFXNGtuTkVSaTYtX1ZyTjlUMFlWZjY5VGFKV2JhcXBMWjRHOXZJOUZTRHhxZ1VnVXBFNW5GZXp3RWZ4OElhTGpH" +
                "Wk8ybmFjZzNnMkpmek9MeUhCa3VKNmd2V1cwMk1QemROX1oyU2trOUZQQXh4bGF6X1pFRzhzdHVYMENGYmROYzY5VE" +
                "xtaTlXME95SkV4MUNUdDZiTEpDNGVJOTQ1WFl2em9wLTdLVnBjYmUyazNWcDQ3NHJEWndwckJmdUk2WXlDdDZqZW90" +
                "UzVBRkdPbUc4RTVsb3RXWm9adGJLZVl0ZGhtckxFQjFlOGJXTG5YbzhpY0duREhJVkZJdWpERHhOMjJ1dXA3bWZzcl" +
                "lOVGRyTjN0YjNNajFkcGtJMkZLN3FVaXBaN3dmejcycFU1UEU1YXZUQUt0NTBtb0FUekdrVm93dkh3dmc0d2tMXzVq" +
                "UVJVZHg1MVRnMFlWUUdfNXlvZ1AzLXpfNXR0LVI0bEpNa3B5dHl6Y2hOb1Y5MHFLRThQVk1ZVi1nc1c0dGtudTV3Vn" +
                "lFRlRFeWo4d1FabklmdFFOeUF5d3pjR2pWT1g0M0k0Q1dRSkNjclFCbTRJMTYwYnVpcUxIaGpUdUVES1F3WVFkOGot" +
                "dWhwRmF1ODZfT3A2cWNkaml0QnRnakFpRm91UjlLWDlpaERialJhRDJDOFdsdldObzNIM3hfbENOQ2ltN2lUNkdwaD" +
                "FXYUFNb1FKU3Zaa0lyUlJpSXM5dTkyMXdieW9KYnNPejJNN1p0U2luS1RXZHduN0FNdEgyQm1rS2xCUGYwbmRjcXJV" +
                "d2ZtS1ZYV2t5ZjhpU2ZEdXpRb2FQZTZjd1lZWmtQb2xRQlZVRVlZOUNVUW1CM2xIbzBoTlBHX1gyV0pFc2prQmUyb2" +
                "9YREVsM0ZjaXFOSnh6Q0EteHRHWTd6d3dTUjNiZUFmMVh1cXFrWDc3bWxrUVRYMjVjTUdyQVJ2LXJTWE5kTWNVb2lE" +
                "VUk3WE4zd09kSG5SQlRoZFN1M2dkSmlSSXVaZlZ5eWtkbVBIUmxqSXZ3V25kdjdhY0RGWE1yRXNhaWx5S1lFMU0wcX" +
                "RfNmZqN0J4dEFZMDA2OE9iVzBRd0t5cm5ucU5hTGdKLUVJWW1YRVEwbmVySWM3ZVBNa1F6Z3laamYxVnRmaFNnNkZt" +
                "SW4xYVJjN25tYzB1U0pya0x3Z09NNjRtZ21vMFMxSXExaVNQOGx4c0NxS2VLUDZtQ0paMUJ5dkJJZ2hkb0QzRE5nMl" +
                "cyb0ZHZ29XMk5lWGFMM3pESmFyRXVnMWFPRkNvX3N6dzE1bTJHNVUtYzdQS091TExvbWVlbmlJcm5BT0ZCRzhzSHVs" +
                "NXU2ZVdDajlsb2VzblpNZmVCY2JJSVpCc1ZDOERSZExmWUVEZlpUX29tVFZHZGF5UkVvR3M2Zm1hQnJLc0NSTU9Yai" +
                "1fQTVzXzJlUjVyLUQ3YzJnZDdzVmRSN0JsUlVhZVc3bDBzMWhsLURQZjdNR095RFJWamVoM2didG13YXUwcmZzWVow" +
                "bEhLU3dXYU9xcG1IUVU1SkdaLW9kZi1sTGszcllrelcxdzRMeXBCYjdZSGRYdXdiOWc0RHYxd08wZ01NIn0.XPv9zh" +
                "wB4MGyuID1hRH0vXNXXQtsAPywTHM8E38oe1NOpxCIGFXz87bMtHXvZzRZ.MeWwu89Msj_Ctumk.H3WmRv2jqrVpWE" +
                "S82_3bkkgFdBoJgJ3rQSObhCHbHSW3Ie_-UBQ-Op3PNxfdUBIYnwQvnYYgBL0AJAHnaNtVA73_2_QLO7ukcXeyVpNj" +
                "N234VF7vTKzZYBajd1R2yGLG4IH-ZJqbuPgZmGS2sTV3K2rNot8UBGftVTkYD31EA_ZJ1ay7iBvL4-xxCAPasc8Di-" +
                "CNAF3ZxLFYDuzi2cU8FJQxnN3WHnx6nggVnBYhlZfZG0j9irI-EiQmhmtWCQ0KOTNgbicP_F6WBUEjG7cyG-3fvV0I" +
                "6GUt2IHSYUYp-HwMSDmaDeWE1cN5o34OGcuRreGP_xOYp7rdCMJAf54hMTBSTExcYxMEw8pIR2qcYIFN.ekNZLiJkA" +
                "kjMsXYOMlcrsA",
        ),
        // HPKE-13
        PqAppendixAVector(
            alg = Algorithm.HPKE_13,
            jwkJson = "{\"kty\":\"AKP\",\"alg\":\"HPKE-13\",\"kid\":\"wIKmf5ISyZZlOkqqjwW707KCxkqEc4cJg7fYFLBkr5o\",\"pub\":\"59" +
                "oD4empWTtMhOR7pGVyBEKEb5lttgUhITCq85eyJGpyZXa56wd-HfoHj9MxM4pg4Se_iwmjBEZZv5UHbYpoUGKW-QFh" +
                "5CGjCCuvtjIAofAShNEaBpQ2dBGnkXeBGZhx_EPA3Fxv33tY9WAoUNVhEEa1sRuAwLI5dFe8ZRLDDCUoz9h1Axpa2p" +
                "xP1Plmj6gRtDayfAU9mvWZhhpwZ3ydbnIEjPFLgwwPYGUCYtNj87i4K4aHa2QcWlyJlSOO0umCHFJbsEsNL0VNaQsi" +
                "eSWP_2FB90mYBuQsY5UCN1g8p-DFicWAAEtUE0uukYe9X5u3z6y7A6Bb9HyAFhKH4TelarS7xSfBK6xxK6MpbGzP5Y" +
                "SBoZF8MBBeMNbLwNSJ9dlMKYZmPIO7Z_Y4bjlnUzCsK-aC_sERbElaSzFiLImIwQp1IMxuC-igzqljtxepYXCinRi8" +
                "yhyiHNMuAlDJAcLL11uW7faXb2J3OdrFLrdKjwNYrOdMw8uZaexXkWdCUlKV8CdJrBKKx3a6oJApUhM3lAolyquTeX" +
                "eGx1AryyhGualBEPrFI3ROcgRHWIFaCYFF7YZjkVB7CYKOVOpXWOdnHCSNOPMWWtGvVERXRbe0K6eeX0iXB_YxddBy" +
                "q3IwCIczXwYA1luZjKjMXORjv_qVTzI7HPBFeVGdXIc5TxTARJR15lEEoLRIOPuzcek2q-KlyyIzSqZqrHeereRhJH" +
                "BPliMsJYGOAsR_NSLLxwDHWggO5mqxnxoNyVMXYPgxerB763eZZtwjBuobvGpwtNwgjlqmZLfLP1wqdcpINlheQZcQ" +
                "sjIO3YdWIQu01VsvmgPAlkSAYnqkhmJbnDk3RcqGdHZzFekkcas2_sSrBsEdqhsQXBWoYkOqrbLP5MqaIaKjQuOwut" +
                "CgsUOoLImGwcwpNYW-gJyj4dckDfhrqcN2zreQW-gqmMgnXUZa5iEx8-xa5sRQmVmKEwls3_GpMrtUV2yG2elPFtTA" +
                "lHxZsgUjm-ExxgxmmyagstzJFFCrmJAqNCKnU9Ee2paKzQBw7qihMvNBNCQ5vtmQq-BWwDQDeMwRaiJYJVqGnNPOUK" +
                "oT23hTU3rPosAGctpODVOyFPLHY7ZoQlqKkwZ7F_dbSWLJROyFVrahcPMtt4AfyiozSqlJAgpfS-mBxieo4WHD_7Gx" +
                "HeSzW9Wk-pmmlDiytqaw9lyCDDZnLxUT2qF55SQuvPYr-JFgyVma4LsB2kARISdQ02eQwZvBlYTHK4EN9fhFMvS2MZ" +
                "YfbOKJocaKOap-djcCMWp8yoyUP9OKuaabs9o51bqKCgcoRqFjqWQZCWXBgbDOyBAhAwlJRyciojeH6NtUBDxSM0t_" +
                "I1q8lQli9nNGKHklGEd86spm1nRMTARzy-qmGTlUb8g9HUvF3ly516YoKeVBcuUppUp0v4u2Tme_llhNa5EF-6IHyb" +
                "jP_VUBg4NOGmGE59kKXURxiAUz8vidSWLO9RkG1IQoNtJ9r3Uyx-woFTUp3IC_eHCfA4Gb5FlIqDUcCRZIkHgOodAo" +
                "fbtWyQRZkAFs_8iQS1UGT-O25ajAD2jMnAgXbWOqdrIvRaMkOnl0QOOZwKkMfok53vOqRJumO8dGIuCK5IUARRdJsp" +
                "F8dkMsrky2M5BA_QqfGIZ7vYfG_LcifNpQAxCj73qrNZZCEgWH3KVq0QaaR3QIMXGS-Ag7LMYC3lNPB8VOUvgC6wEZ" +
                "Idmct4NR48IPNDjOEihG8qzFgtkZ8rdJ51UA3lFFMZhRsucj-GGkhChGRkib4rxL-Rkoi5VbdwxZkOYIMDhTXYN3pU" +
                "OG-2p0Z4y4_TezT3BvbtmzEDOiSUiSOvMVSphsEeAkv4woy8he85DPxxMwsACgpelKX-hjqYMaott-8WChtrrENzPH" +
                "lxd6H7ipoyo9nACk8Mke51QCBxM1Y2dL-fLEKjMDblS59wsk1yHI_BF6u6kdDAhvfyNQ_4g-uFxqSkgbC1FYs7jNgu" +
                "ciJEUFSfNta4ZDUcyWrrmHmymm7dwGzHBWoaBc_cI7ghNGM2yGhWu3XSdLp1aLnaCiRXeYb5UNiRXUL6CNAqp0K6GV" +
                "HkxowUsEBIV9qA-BiLg\",\"priv\":\"JKfunEpR_O-GX8PenAcjHl37FB3kSP3X6v8Bg8HIcIR1snymjQjiWomcAq17H" +
                "bYyeeOm2yIEgzjuncXDElfXbA\"}",
            flattenedJson = "{\"protected\":\"eyJhbGciOiJIUEtFLTEzIiwia2lkIjoid0lLbWY1SVN5WlpsT2txcWp3VzcwN0tDeGtxRWM0Y0pn" +
                "N2ZZRkxCa3I1byJ9\",\"aad\":\"VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJpbmc\",\"encrypted_key\":\"A7QASMGmBzx" +
                "W6c03sNy4wWpCV2IpNMWZpGMzU6potmBO-VehOaVw8vteHXEL_ARRxHUswAAQKBND01MeyByhBUjQ6Z_3IqDseFE54" +
                "QQiPGdI44Cz-XDpbux06YP1z6cyGDxcX25UOU-CID_g8wG_TIhmOIEx4PUSuCz_ZVZniLKDlIDbWF_v6NR-BhYC6y_" +
                "_2mxfejVIk-ONgGPOKzY2CnmLRzb4f2lWLzD3tcAXDeGCYnomeVS_bea2cygy2lsuGnfAvqfGztHiY6dbIuePMLEFu" +
                "PYbIk6jlbMewAmfqH9hqxdmDJNLesqlQIwCyrYJAEfPOjsXgWeUhnkWrMN8r0IoCCPtpzvIehuYYCkjVQS8GDAfwg5" +
                "CKxRRZ7Ji1B-SDAZ4_rTwgua_cxWLMeXFokqw2MS3x6Ssl-Hw9Ielaqnt1crd6gYHBnaPL57txOyX5J5pRBhENsfQq" +
                "9YTUWAnzQvOaGyo9KHg04I-RI--hjQFGvtdQEg9UrwEEsVYAk-AUU-lqAGw5b6yVqvbZKkhnxHAsOYpmXrmAd_6ABT" +
                "1Imovxggj09foCoS8d2foO8ddQh7Vu0w0unJNY22bR6o29L5Ac1tNq4Co0TMztnmOUnR9o_Tlp_7Zox87UwClvJj8P" +
                "O-b81yBaZduQ311WK50d0fwH2PruOTvWiPS1UFs3EmhplkSchKAbkCHSASvcBlbE-dzvF-FoKBDpocQc10C7h7ap2f" +
                "l3-2amAlcGqIvb8LuzCM8vxqCRxewZtgbfKPPTQvEzYPx4Ub-Unh72MnHjH-oPylXY5p2cCdqi6xhJwEE-dqXtzn0z" +
                "50JsisNuNvIM-nmALE8JFknNWqTCMskSTt98b9OktDA0QMNuNdZkAiOgLYf6UFGWrt0RJyKRVLlKB4myD-YbKLw9nb" +
                "tk0a4I6Dk2rSSpGJ_KZEbq9G-OQFIcved1l8FRGCM8hA888k25jxRxrfSjndnSs_o3nhDdaZBQOBqzm1mYQm4Vc5eq" +
                "6bo5F9JbdvdXVwWS2sZsz-ef4qOoY0HS0FsgwmE4vnMLcsQCQuBgRONd6PL185D-PryaVCig98n0r9MPSKSQrvtam6" +
                "vVqbrKdubBniUkMndhnGg1cPoU8ndo4yS9gwqvtqeWhVNeOCu-cHtvgHO1F0-5-CHt4y3wK5RyhCZTt1JirBZivjDz" +
                "ZNM23c51qNmLjUWlGzeupK5HJMe3qScz1KRxVxJXleDL2XF8X8_5PZm7Xc-1eE50AaP-4PgCGDvSzEdxkle6Epb5Lw" +
                "zGPD8w8frzil7xZr5cd7rQg8_Il-MZUupS_YM4CTBL6SgIlsa5DeMoKTbHn1EXI-e32RammLK79-8exaeaCBFscqqn" +
                "WXbH4ZW_mGHsgmYPy86U6RXARFgNtsOe7atKQNRk_Xsy7-EGV1kfEckX4VlhbyGl5l5Wd5PhMAFlUiMvJ37uBFAVEP" +
                "yzptrIxzQk4dMJdkeHKjDFScThbWOxwJlf3es9BiG_jr3cV1jeIpqdF78ZmG0nfGbbPidzweVR9QlCvjYgFU9ZhakN" +
                "LDoErV_euHoEOdWSuvV0u890cth5InzQzqxtEQb7hrHrgrCUQpclMRw0LoHQligiZnl1quJaWBljyBVxjLHAVkwNwm" +
                "zmOgcnzrgNJw2iKmbJ0V819rmHaoXl5Qf5HMReaBLds3qIFjkVapofh2UMgJbsPdGRshFnpZLQZZ-tN9SKVQhZSqeI" +
                "W7n3bjphf1spLCc78FycqyqRr--ZZBcZ01S06Jo_hfbHLUomm0v35JVc2K81LZNHq62gDJYJhH0cww4oE8_M0wKkjn" +
                "_TQ1JZFxGWkAqnG_MVLxhrIyYosG3ufWoC-lVu9Qj8L6C21flexkjs54kz197UoDqEOgUIBA6dY0f_hy-QZjtJie0z" +
                "NWZc-uEoia4UKYJOwpnLE4grZdN3rA6SkeaY_l8zewMuMgO6pNlQiyZyFDmyywzfEB3eEMc6KcimnMSuZGG-J_UmEn" +
                "ysYAve5AbnpgdSuqRQj8kzb2yfNUwV6fcl7v_njYR9uh0m4Nqc7PB8OgYS8rNv9guGy30cjj-UtrhqksXCyr2rweMW" +
                "6md7rLgbY8\",\"ciphertext\":\"09RTEoHUgifJuBgWnroH3CcK_8dPA10jT6NxNV9hN8TDF0007BvHRzKCj0uKVqXk" +
                "a9e_4dN36g9mrdDTvaIkZKaWdFbLTz2xNjdYgEAM1FsJ-XBx3KfEl1mvm4vSjOG6MIKtGTWIqpx_tGFSMSqbO7H7ct" +
                "VJW7b70p_NPvMKM759vzodxbUjlNc8AtM6YM8H4MNTI32z8uKzdxESNksyMiLEYGn2fftQaq5O9gqrUe9ojW4Q22km" +
                "Tu52rhIQ5TIOcLKX4QQuv7c0PZbEr0lPGbyb2N0iuALwOVy8xeIl4b_vRRQYJf9MGSEgVOjcDF9Pfjh8BEfv_1GpDQ" +
                "yM3HLNWDQgJY19CmibuAL9F-Dz_OxETiHm8ebrZwSKBudmd0vlEg\"}",
            compact = "eyJhbGciOiJIUEtFLTEzIiwia2lkIjoid0lLbWY1SVN5WlpsT2txcWp3VzcwN0tDeGtxRWM0Y0pnN2ZZRkxCa3I1by" +
                "J9.VoqDQcN9sElKe9DRwlCgccR1tOK3VhqjsjXxdN3ypaKYrIlkFRuBGk9b2581ucMkchAI2x3K8DUlqJ3ORu-SU0E" +
                "bgscz5IeP6lwmxtvl6-12Q7n2Tt5h4pnQrZemixE71b0TCC2c3vALCKt5ivRUB9jfbRC3-dheXYZjt_KZW2uqhljbL" +
                "JxraITtrBfFtw7vbOGvV7n_cLBaYrTNjcU8QnsGWQX1FRi0yL0CpJvA6Vzy6VrBRGiR4z9t7rRCcIZPwBAhQFYDUiF" +
                "smhHwHDo3FN_epfFRHPClgREtA67CY5kBO8aKkPrvRijTRKqHQM0FVZCb16DaUuhRvqUXYUe5xNcsOsjpjRTtZWNNA" +
                "mVy7gHqDIr2DDZw6SDzhN5_z8XV_DzfD0ziUEKkYzyQI7R3GiiJ85Bl4vPIeSR0cgxquN5ZWWofWsQO0OPgZPEfLO5" +
                "kZ5VUgsMIReanC_b0gezZsPCoTrijKE6pS1lFqtgxujsc1LHFApuHip4WMrxYj7vIoyO1OZpkcGuz-5rv4KqVxDhM5" +
                "-2Kb6qcAFLKpb2sAerp0Pewdyatj4LwtKmoC360BqEhkn21NyCsfl1cqpFu2DmZ72S-DKgYoq68wCD-mOndFc4hgxV" +
                "yADLuOMwFsbwTbDJ5GlKuPTUfblWwNn6pIwbzMC-clxhglUkIG5VbkQ5kVxPhVNlwZCrlsUMUbTrblXNzPqCrxB0bp" +
                "eI2w_1dng-812-wh4ncv5Ky61MShFkQ5uOz3qTJ4zkOx7pZQS42-_nMicMPV0lwAWi_IBjBsvcocwstcuXxbD_yL8-" +
                "Tzf357Chtms-XMe1JuNGVH4AhDdDOV57o7noByIbRX9ner2PSyd3TYCfeS4TocF2zmZX_bO0A-sAqyPI5ObqiDK5gk" +
                "Y3vccuzCP6rohuRluaBlTw1RcXXHQPtf8XJJ0u4yAornBt334E20TLAgepXgtDgwBx6bgD7x9E5hNdRVdpLj_EaAnJ" +
                "J2lLEqY-0mFEnDJdRK1yC7XzvWE3ohNOQBE8jiUSUEy6b15l0El_BagVCNXHK9QAwhVjeUhy9W5u31kzw7-OHp4JR0" +
                "0icG8APd5uLfZqdmXntFea5ow3NDurTtH8HBo7foX4TlX9zmsgramo5ZLjz3hRvovQWLSNSQG5ZqpT8xqfC8_RKvq-" +
                "Ak5TMnLQd2zhXBZlM9ESJqfSeUm59FbKjPdx18sj7S9Etxqqb-RgoREMKJamJ-dqx7fHgiNNR0tlJk9XQKUN-jgSRx" +
                "rnZvCN_WljUdoiBnlrJpXIx4g7oRXm05WfgDrmV6-fYE-8ddCnA3RgG_Hxh1WaQ-thyS8ZIWIo3ETVTZydrMorERQ_" +
                "ExGuckbvsBRQm40iFshOtTyOKq3MXGjWxQIuje7HuBnioJxNfHV_CLP2hNdMJRXRDe-gy15K6L5mWGe1jGt3q68Fqg" +
                "KOC9abNy9AKjZFcp3p3gj3QNNfuca8Eepf0DVCWsD6n7b54mRmsHDQ2BX_kouMJXU8TD0N8wBaAIbM1zsW6N_j0ZyP" +
                "U2m_OO7KZ60Ak0NXKMDt4sk8c0qVXPc5yM_DeDF_6jXBU9PqaNyq9eqCX4WYblv5HfoRLoWlhYqGuMUyj-3jVW6_mO" +
                "XEtrLgbESadyvV21l1qy3B4PwQWj56Ee1QpJf3e2-jmkh5BXxocGtIi0YhIlaz4q5ZFD0HkkYTQ3FQP9W5G8COK66J" +
                "lP93l1S-5d5ikg-ZhUyvM7cN6WpgBUeOm458oaaeJtRG6YeaBr7l_qNpmqS6BXU197KR50hmVwnCV_v2JEsKOqflKk" +
                "afhn3vibE--ItHXUiXu-axlVAodXBKcOF_pYTHZe_26Q1CECQxHtg8MZG5NMcZ_ZNUohizSvNj_x5wtAR4gaiP-eiU" +
                "5vNMK8p0ch_NQ4BNw5iNIdRaJnLsQ7zsRgiCQvK0F_Zk9OXKKJdAtbKrmw2PALBijJE2IdIAgJyafqu9U4jFCL25aN" +
                "XmV_SgHkFhDYB6Y8e7lPcWMOzbfmAMwAqETBqgifVHYdtRRroREhIWZRdfFk1BLSboPBi32JYjUwBa8oGoMPaWKgqR" +
                "lIuoYRFy06Kgxq2pqiLYMZdU..yvdUQEJ6vubOBf7_3ZTn-_jn-11RxwmNp3mGRlolntghI5Sh1EJjnhRBsOKhP5Ao" +
                "RdCesJhI--Cpj16sCWdF6_wBTFl9HLRJ5OrIK7u7ew63eGBF6e3RMvYya15pffCgL0LNDMr4wRJW85_ys-k-xSgCI7" +
                "5IiEMdUd1VubrN-xmbGvoSoENhHdmHvdV-Geq4leqPnlx_9yPe4tOZM-QR8zRFrJPXhXDY-pPHVk0ZUk38J7UZ_1WS" +
                "syGEL3Y8lsFM9RyjByMRG5NOBPy5-yfecIHidLgoUH57JqSQRMu1Us_cyvriYFMg9L6gAVpScrJsLrvlyLcqEGt4GQ" +
                "hPuYJ-1ObQRA1sZO7kDZSL-jOtaYVtkx9WXGyM0Qp5JprkIY_hhw.",
        ),
        // HPKE-13-KE
        PqAppendixAVector(
            alg = Algorithm.HPKE_13_KE,
            jwkJson = "{\"kty\":\"AKP\",\"alg\":\"HPKE-13-KE\",\"kid\":\"OJo7M3Ej3shaFw4VdozYxtqoGXsMA9TDkwy4Pvn0BCo\",\"pub\":" +
                "\"h3uSp1uJz_gkIKvKFSE-v6IM7SQ3hRZpDpxr-3Wym8lDvzRM6yUrOOzPQKFtUcU8FwxhUmVlMneNi7MenyAW_AyZt" +
                "kaCAhaZhWRUGnUWcCNZkFO8K7yNU5qX0KzDE5IlybiUH5GpXWrLx5fNqFU7BpzCe3K6X5JHdLG-ScfOVfgs4Eaoaym" +
                "4W8oGLxpSrBqZ_wYhsSiGCdguTIWfu4otmFMyaKIY46uzRTR2dvrEH1eZDhUc_lsULUSGS-IuwEyBI5VNHgJj0YRux" +
                "EgU92WtFLlaRigckszNR6qrn3QgQZdC_Pk74qWPJlpbMIhs-ytHTqZhi7RluIUeDMljOSNMNMw7nhe6lco61sSDirK" +
                "4feYFqCcjMioL3yipPJkWWlV31MM9izaXGSUhroNdAkwMCDaUgPWN_8de7ZpNTIcnc3k5IcUg1qe0P2mYbwwJkPDK5" +
                "iKVscqdJhMA5wUK6bO6VbslDJIhfIp3a4tes1FFiDQtrTBtz7vJAMM8JKBEy8nISMfKM9ZRu3F__UvDFmskvdl-YMd" +
                "Z5SxCt4B4HnZbd6t_MzWGXZoFqOuaPEILzhcenNGkUxldIwfIM9UKVeGuYBNrONyef_BuCpjGLCU0RwVrAJExLjogO" +
                "_ukK2ipHMuA_eAB_YNEaQgarKQb-ZpojrUZt8XMSFM2dATITGHOIrkkBQFmIwHQfCR92fwmz1YzRGUhHXRfjQGF23g" +
                "5u_IEI_wPComPAQE3h-hajAA9bVxikYcmgQyUb_EXXzRdJeVYC1jFWaMiR6RwX6SsP-fBiIIxk7dUhAY0XXlJgZok2" +
                "PUxLuIqroV0X4A2VZMZQmoaFAu35CigSeo3kXKW1UkU6KGKYQOA05CnsVJ7JmJ2hiJhXfFP4Zi77xSQF7SoxQsi5Pq" +
                "zuglA2kg2MRkq0fC2HxGWoVOe7yWBTEAvlvEHvbgo3lup8MUCsppEjaQgJbJFOilbpiV7bKJH_SCkDfE9LqUULeOyk" +
                "XV8tpaRteewTdZQzJiVLVkLpvQlVJQqGoKbC8cXD9UkPAJBD7ASEvvBYSqlSMIycHunJZdkzduGvJO-O9iVlmtgisS" +
                "5wpx82re6IzgT1bsniBECY4l-AFs37tuDhJZQp8kOulR4icCcemyEzMciILI0MiEB_4skaXmFY_m6ify1PLs_ECRZX" +
                "bWmYRZO6TpiBlUDgLSiwgVSVUIbyAxL7LOiVZQ8_5q_xIeIsyUqYkcecGSdUsec7MJInYQlPJKT7WslMAAX3zl9o4u" +
                "bt3aBXTe8pSV5uzdNVFSL8rKed1lWw5BkT5qiJSYy0EvDemY7MUeRgpwntyDFHRSD9-Es1OfB84tq2YpeHBR2g1Gnb" +
                "aEmflKb-3u20eB9SQhrHok7kwl_OSCEm6ELjfsI1rmxXbxl_ak-AEMZ_hu75Myrc-ADNfYWexmRJZFWtCY1VJHBGjK" +
                "Vb8eY9upzw2PI1bNx1CAIkTQtYOCbi3nK3EFSgdVudZMARbIgPRcX1CCunFgEfTgRm_lxEcq6Qkca59JcfWTAF4SOd" +
                "Boi8jQn-yoTX8uZrLqqH2gCHUuTZ8A4nBULgSB8Z7sbdNB_lOdyn_yrFpACAEAl7aJ6MWhb-tPCJ8BSh7Qw1ypCWzV" +
                "XhVScReg9ttkL0sMGYyyRI5B2dgepYJhVMLwsQAIgdpfCGSEiTWSs2TpLpVi0znww9QPISQIa2pWN8Ht5PSW-iyefV" +
                "dMYDosDzbOoQrYNwVdhB_k6MhifKpKOrzAoQZYKdwg0krKV7ftkq7pQ-9Mc5HowjMmDfLhltEAJHtVtbzy3nnYI0-J" +
                "4gAa5iHs26UC9IQEALFk2Gxx88kO3CPu3SvxGK8zD-jlrgvMffVNExgpimqghNzyQhPMSw2AeA8U5_fpF9cbN0UQJx" +
                "7t6gmE1c7kkepNATRecEeesdrvKklyxuRazI4GL7qlKHUykktTBwQQfhNo_VMVArGSU_gjM-VaWIEJxefMJnQFsgqQ" +
                "0ALvBAsx0HCK1OcUkIuWaafccK2yKv6Vvf9wytulxiXknDkhMV7gTWYKcuHWDYAJqezqBlWV6yvGGWkGqWquq7HwyP" +
                "Y-uATVbu8mdKz_H2sgmYdQ\",\"priv\":\"TK5a5VLDLOMcxsYNS49vGjawNMMl0Bbm846PPVwPAKMvawmQFwwVBD-Oth" +
                "N-LrGWW6f-d2jz_RlIcnSPhckg5A\"}",
            flattenedJson = "{\"protected\":\"eyJhbGciOiJIUEtFLTEzLUtFIiwia2lkIjoiT0pvN00zRWozc2hhRnc0VmRvell4dHFvR1hzTUE5" +
                "VERrd3k0UHZuMEJDbyIsImVuYyI6IkEyNTZHQ00iLCJlayI6IjA2dmlReUFxSHZ0WE14R2lFMmw4NzByOEktYXRLOU" +
                "42ZUVhcG8xajBMX2dGNEp3MUF2Mjk4SkpVY2VHemh0RHMtSHhia01LS0Nsb1JHUU1rWEN3N3VYMGR4emR2U3A3U3VY" +
                "U3dDcmdYUEFXSWdKMVUwbVhTMFAtNG5XVjMyT29xRDlMOEFvdUc0ZV90bzYwNV9RcEtiSjc5NkhSekhQeTBTODRjVm" +
                "k4WVNWMWpCbGtlbnZSUXNEWHEwUUxYRG9xd0ZNN1lmRjJZLThqQUJRQ0UzQ2J0T0JYdi1SZ3dSN1l1ZjB1VjFzZHpv" +
                "S2luM0VQTmoyMXZPcm1iUS1RSDc2YzVwR3NRaUlpQWRCUkpud1JhRFJJOE5kYW0zMEFNMWVQemZ6UkVJR2dvdjhBSl" +
                "daNUFWb0RpcTFSYmR5OE9PQm1fRm9ZNjJzTmZacWNIWmlnS3czcS1EeExLTmFpaEV1MEYwbDJrQ01BckJ1WDFycjF3" +
                "dHA5dC1DQW5mZHhlazZlWWNoazFWOFM2RjlEMWFpUEJXeGhoTzZxRWxjMnZNYnk5eXRyTGl4d0t3NVBVaWYxU1dqZE" +
                "h1dlhnZy1MZDlyWDIxckhWc2NJSWRMMWI5anJxSEpjeENaN29WamFiV0JpeDZDRVEzZkU5RzJTRGFTNG1uemxHQUph" +
                "M0tmY01iQnU5Sm1QOWJDTjFQUUd5b21iWUNLWDZqSWstXy1lOVF1YnFicVNYVVVkNlMxU3ZrZDdWUmNZdHVmb1MxaW" +
                "dINm5ET2UzZHlvYnNYLTJNTHVndlhYYThxT091UzR6eGFaMVA2LWMyalg4aG1kM3FXSGpOc2YtTDk2eVFvd2gtY201" +
                "ZFZ6MHhhLXpBQy16cUYxOXRGOGQ5dmdVQlpNUC0tUzU4OUhpQVlLNG5MZk1CemxvSTRCR3pDN01hUElKSmp6dWJZWG" +
                "1MQWhFYm0ydzdtNTQ2dXNtaUQ2NTFPUUcyVkFMM3pjQ0hBQW1RLWpYalAxZUJKZGhCMnFFZjdFbkhCRzMxY01fNHF1" +
                "Rmt3TXNILTVnXy1rQzJuWmdOSW5HNlBHdXlTMVp4X2VyaUJXVUlNOXV0TURtWG9UOGN1RUxiMnVBODhCM1RGN1BCeD" +
                "Vick9ZQWlIUnI5LWI0dHFmUXJ1UTlvcnNHaWFDNDdOazBid2F0Q292YXl3UXhDR1hieVU3QUE4RUJhSm5UNVNTV01P" +
                "V1JBMDRLWU1PTFluX0MzazRUUm1ib0dpR2tjX3lfN1pKdGxjTnUxVG1xblJySVRjQWtQUDZNZlJxa1pOTGlUMWVQSE" +
                "laSlp2VWV6ZkdMb1cteUFKQmptUkhvRGEzSktqQmFSSVQ2V3dFSW9LbDBTZC1Gd3VBNlBnV2lsaV9yRWwwbHRVdWlm" +
                "OF9heDJ4RG0zRnpCc19sZFh0d0c5MTZsMHVwWFYxUkdwMlZmTlc2ak82WjRRM3VVbU82eGtnUy1VVklwbnFMdFlpek" +
                "1lNWdCb2Zhb2tMV203bVotaG5VdXpwNGhndy02RWp3TlRHWXp2dExseXBRVmZBM1pnZnRsVFVRYVhISDRsOFVHWFYy" +
                "MTYwdUs0Vnk2bUc2WEIzbTJLekYzczI3cHY4Mll5dF9qdFZxdmNfcDYxd2RpUkd2a0Y0RV8td2w3eUZaNXpqZk1BRj" +
                "gta1FhZ1pTLUhWbGtTLW0xUjY3THFkRjlRcnNmSXVudThFSC12YW5zUlhxUmhUTjByXzRGWGZoLTE5Y1ZjNHFnem1I" +
                "VzMyNHNfZUxWa2dRSHVleUczeUlyUU9LTkdwbFBjWWJFVmpuS3pvMUc0WGRlQVlWWjc3YzUyTGdBbTBlZnkycFZMRV" +
                "BTd042TnpXYTktY0R3bHJDZEd1dndzN2t0dnpUejk1czZDRTAtNEg5MHY5bERiNGFDREhvVTJiNGVoVGl1QmpSNXB5" +
                "V3JGMGRicUYyTVFMaXFqWHhmOWNzWnduU0U4Nl9TdXNhX09TUlZpRXc2VzVOd2RoeWV4UnhKN1lMazVoalNLanVyNz" +
                "VVUm5XQ0VpUjFiNERhSXJ2ejFHd0xES3Flc0lWR19ZUEtLY0NtdGQ5VEJPNVhFWFg4TEFwNFh3aU9aT3RZUElXQW9i" +
                "THNVVDhZUDdUOHZ3MlJCYjlyeFhkZzg4U1pGYTlKaHN5b0pmRllXT24zc1BEWFRCbnJsbFZhQ2tGVDhScW9hb2lDS0" +
                "9VUWM3czhfS1ppcmxGZkNyZlNLTVhhVFk1c056RmxXT0hyWmlMMjlYZHJrZHl0WVc3ZExLWHZKUnNtMnJfMFB6OEZp" +
                "c09kbXZ3LUhOalFKM0dRZUY5QkNIaUY0UVdpa3hsSjMyU1BjQVZRRFp3NUEyQlE5SzU1M1p5Yi1xeUNlUUlqZVNMcW" +
                "lXQnFhNXRyNU82cGlwQWlZWU5GMHRIaVlCVHNkbDlvdmJtdnZSRTd2S0VkMU9XUkstV2VvNFhHOVpJN0w3bml3TUk1" +
                "eG5CYlJzM1NSUXlZVGNwbUdjS2dqa1pmNERhMzltRkxISy1DbmwwYzRpZjFwRm5IT05CZEE0NHJzR0RpN0UyRUZSSV" +
                "cyOUJvZDJnRDJWeDJrTDhjQWh0UF9ObnFNWHhTeVZkSERwaHRiXy1YZEsxSkY4LWJ2eUJsTkxVMDNENktZNHRtVVBm" +
                "T2U5QkF0bWx6STVPZndRRjNUWC16MjNfZ2pzcjI3WWRKeE1lUWFlQThNVEZadW80Nnd0ZFhVelJ2ME0yV25yaUN2bT" +
                "lBOFM0UG0walZyalV1cVJ0SjRLNHhMbk1GUTNkSWdIbEFqdyJ9\",\"aad\":\"VGhlIEZlbGxvd3NoaXAgb2YgdGhlIFJ" +
                "pbmc\",\"iv\":\"4kbBObrz8_rXvess\",\"ciphertext\":\"rp61DElcDQKgF_QsxMP2YsdsXLUdFiBVV-FcfEg7rf5Dgn" +
                "y1s5YnTDs7d9Y_TPwWXEIhIUmPrsSlSd2VJPEmzW76oY663xchZ4VfXyQGHV3wmBWAIpNm1rm0cIUgFJMUIkGsgGiF" +
                "Cs2mLhzQKpASFzzA7Iwu9jxnryhw01dMc9xbOYJ_fNrMWQI5aepqyQKQcfCkSU8f_FSvp9NQypbd1jOf773NFk-vur" +
                "wu9mg-I0P0UnIWcRWgQpE6aXzdxZ3f8VzxxTBjpPw_HertfqyW0F-YfR3nHXwqnrItH1oY3NZWT8rPLujEqG4U5RBU" +
                "Y6fbNUiPc5FQCNNseTRUCWZNLFoLKQdHL4rd1IVK3MXMXuD0\",\"tag\":\"857uXyIeZ-VhuBmOFb6Y3g\",\"encrypte" +
                "d_key\":\"P0RlHe_TVfzgUj-hqTTlUXJgMpX8IJ6VY9sM_IWoAj9D7mEVC6Hrha2xnIeUOp71\"}",
            compact = "eyJhbGciOiJIUEtFLTEzLUtFIiwia2lkIjoiT0pvN00zRWozc2hhRnc0VmRvell4dHFvR1hzTUE5VERrd3k0UHZuME" +
                "JDbyIsImVuYyI6IkEyNTZHQ00iLCJlayI6InZjaFdSM2RwVTFjNUVnYklEVWxtNWVUVnE1TVhJWXp1NkE5LThCVGNG" +
                "Z2RWR2JOMndOWERsejhNVmVuMWFjMklPMU1KX3Znd0ZmNjJlNE5NSVZsQ1dCbUdCTmtYWlByaVVoWGhxUW03UjA5Q1" +
                "VjVm1CX2Nud1YtYnpHQVIxcHBfS1cwX0xsVll2YzZpSnhCRGtyWFdOMjJLcXc4YWo4aGVVaXVPWXltbmQ1ZmxYZjRz" +
                "WjdhOFc1bk5vVzJqOXRJNnR1ZXlDSnJsNXZDQXRHMjVDb2lqT1UzcnczaGZQdFdlX1hyRENHa1ZUbUpBQ00zR09SdC" +
                "1NV0xHaDlxeklEM1UzMGhaQ0NSMXZndWxETGhGWXF0cWFyckVZSkFPYTNEaENUdWN4ZXc3ZkNuelhmQTFxRVMwcWJo" +
                "TEs2VHA5S29zYnp1TmE2TDlPQVRTQmhFbDNjOEZydnhwUU8wY0NDUEljWmstcllhNV9HUU53cmpDTkdfMGFiVFdzc1" +
                "c3amlrUUU0ckVwcHNDYk0zamNINjBjVzZtZk1WZW4xNE5VY3pFMU1EeldlejRiOXdCSWxEQlNoVU5RWmltWFdRWXdu" +
                "ZklHSlFiOE1YT1BlWVhYQVVPcEtLbFFocjVSZEFyTXE4NGZOY0x5RzdjMUwydENSaUNjLTBWZnhaUmlEd0dNZms4UG" +
                "5kY0pSQzhrUldHSTJzTTNGdmJpaTloV0JYeWYtRnh4Z21EdWY2UFI2elI5QzhBZC1YRHdJcTJpT0dNSk5NWHZtNXk3" +
                "dDV0elpDNFJ2cTBQWjh4QmlmWHotWWhVY1Z0WnM0Qi11aERuQTJwZ2VWMks4Rk4tVGtubXlFd0VVSnNrNDVhZTktMn" +
                "dLaVlha0J5QTNsdzdOZkJuN2diaGI0WjhHb1FIV2RYSGJtLUtIbGZiS1psczBEUC1IeVlWVWVDdGdfcWVPX1BweW5F" +
                "a2tzOWdXTmpYZnNXSFFxcUVNVmZyMGRKcHJKeU9SSGtzQWFSdEUta0VvWTYzOUEtanpMTjBSdUZKSnBkQXpKY3BkWH" +
                "RGMm5KQ1JYZExNanlHV002WmZsM3hXa0ttV0VUNmZITDdQZlJKRWFUM2RRR3BBTWlCRm1DTTQwME8tRmo0MXNndUJa" +
                "bEF2RUF5VjZaNjRpalg2dHA5cTI2LWJxd25RdUZBMU1OYUg2YVNRSXJVM0Z0ZWI4Wm9MR2trWjJCOEZNRFUyT0sySD" +
                "NmWC0xd25zVWpya0RIZDdrMU5XdDdzdEtKMUJ4MzVFUzEzZUc5NndRcTZYb0FQVXRLUktuTkowR3VqOTdjcTRkUDZj" +
                "aV9RWFVKYld5ME9jdWFtNU1KV2hCdktkdTZDUzhrSU5WbDdndFJQOHZKRDg0d1VBNFlKYWpwXzd3YzU5UkdIV1FRSm" +
                "NXS3duS090TzlPUDVTQTgyLTBucHY4Tm5xLW1PU21DYi1hZVh3SFBGSkNIZU11MUtoZmY1U1B5ejdaY0EzUDVzVGZI" +
                "SC1DOWg3aTRVUG1qWl9lek5JNW55dTZqYXNIVkZtODZyd3pUWmZGVS1lbk5iMmZUcE5DOC1TUFl4R0xVdDZZOEtJV1" +
                "JmRFpsQ1VSUy0tZkItZEMyYTVSSUtFSHg0VFBfclRwc2h0aVFPcGhWX1VmMFhfX0l5U0pyeVNxRjNfSTJMUm1wZ201" +
                "ZjRDWVJXRTJmRnd6QXJWVW1fMTd1ODdGVHVUc3k4ZThPOG9Fc1lKQzNhSzBhQm8tVjJHM1hpS2J4dk9fTE9WOGk2M2" +
                "1ETkJUM2Frem9tM09lTFFvR2dhbWI1d3R1cXJyTTExQVhPdERZOGI3OHlMU3Z5dlA5ZjhRdWhBQlhCYlEzSUVVNEI2" +
                "LU1WVlpKNEdDZ3FPdlc0NHhOS3Rnak13SVRpYy1mMkhaakdUaVBkMmlnNzd0SGVlZjM2UDk5SlFHV2ozX1lmMXRVVm" +
                "pTVDJ3SWNGSnhrYWVIQ1pqUHY0aUoyRTJ4ZjZOZW45Nk0wVDlkMGszRWhDdWtuX05uWDhqX0ctemVtTm94ZVVORHRp" +
                "T00zYzBiTmNMVldaM2UwTFVHNFhOeEpqSnVUdkc5ek9fVkVsOGdUV3llbTExOTg5ZkhINHotQWxlYl9ZV2hfUm9DT2" +
                "1GOUtMUWtnQ3hwR04wZkpJS1RfSVJNMERieFRKLUxVbFlDX2RGTjEydjBDellNRlROOU5FQUFmdTQtaV82c2lyajdN" +
                "djZRUkg1X2xMVjFRSjAxTldCcjdhejQxcnBBRVFsOVA1cXBIS3VhU2dNM25nMHBIc0tmLUhSTFIxV2J4VFVVSTFCbH" +
                "paY2U1aTJORWtZV3l6ZFhlQnFIWC1fVUdUcXZQTHRNb29MSHd2dm9vYmpXa3NqckVaQjBPZXZGXzJrXzlIQWM0VzJy" +
                "OXdLclBNMVFSeVYxM3lhRkxXS2NXblRlUHNRQXJBMk5RNGtsTGNxR0VQRnpGNUxMNnV3dFdCZU5pOU44c1R3XzQyYm" +
                "NIVEc2LUlCXzFMMGZqTEg5X0ctOTFxeWtYenpjYjBkeWI5RVNuOVROMHlhQVI1dTQwTXlkVGJ5MlMwd1RQTExNMGt4" +
                "VGRTMUxpdG54SXRFQVRhdEFfbl9TMzlIYlFMMmJFZ0NEUXBuUU9VaEFEU2ZVdGdJQ2lYTEZuVzZLX0Z5ZnhtdExhNy" +
                "1pblpLdGtLa2J0NHp4LXJlUnBjWWI0TWxuNDYwYXNzMGVuYzFSMVpOVUFPalNZbjdYb1Y5WW1qZGhhb1BLUTJEWm90" +
                "UnFqeXE2R1l4SHh0R05LbnVNOUNKbVFBMCJ9.NblHYeR4VJuwv8x-oDPkCG93nKNQBwla3QWw5eb_HEhPRn_wTVPfo" +
                "lDTuFk4LXOC.pmOmnDiJrW0Wzr1D.cNEPZGEgnCttzsihzRc14vw6ZMWDSU0VK3AJqGHhCyffGoR3ZigtJVy7wG68V" +
                "BtEBdbe1BtTbXtP6E662zYJXybH48g23gJ-SlElmunc5aYGLYwPwctIQZHW1LUiLOcrsR1XDzCIXN7T3TqCFYmPEDD" +
                "easeU4y1jL-Ho_dHvkyQrc7oOpE9-y_vbl60oT1mRBH6YKroErIcilFoxxDpBWraAIBL2herQij9GCkVTg5tUwkpna" +
                "edDhFwZTHMvf2mmfn6v5rC5EOqKFZEtQFgpPJfzDCG7_wNwLw9QI5RYtfTm5SlgFTkY-YnvDQjNgMmrV8Tfzqt_8Vt" +
                "gXbQ7FdrcrTUXeRj1SCFWDr5g2ZbBW240.JQvmVqR8rT6QqANUI06G8g",
        ),
    )

    private fun isAlgSupported(alg: Algorithm): Boolean =
        alg in JsonWebEncryption.supportedHpkeAlgorithms()

    private suspend fun createKeyPairForPqHpkeAlg(alg: Algorithm): PrivateKey {
        val kemAlg = alg.hpkeCipherSuite!!.kem.kemAlgorithm!!
        return if (kemAlg.isMlKem) {
            Crypto.createMlKemPrivateKey(kemAlg)
        } else {
            Crypto.createHybridKemPrivateKey(kemAlg)
        }
    }

    private fun kemAsymmetricKey(priv: PrivateKey): AsymmetricKey = when (priv) {
        is MlKemPrivateKey -> AsymmetricKey.anonymous(priv, priv.algorithm)
        is HybridKemPrivateKey -> AsymmetricKey.anonymous(priv, priv.algorithm)
        else -> error("Unexpected private key type: $priv")
    }

    @Test
    fun testDraftJoseHpkePqPqtAppendixAVectors() = runTest {
        if (!Crypto.supportsSeedBackedHybridKem) {
            assertFalse(Crypto.provider.startsWith("JCA:"))
            return@runTest
        }
        var testedCount = 0
        for (vec in pqAppendixAVectors) {
            if (!isAlgSupported(vec.alg)) {
                continue
            }
            val jwk = Json.decodeFromString(JsonObject.serializer(), vec.jwkJson)
            val priv = PrivateKey.fromJwk(jwk)
            val pub = PublicKey.fromJwk(jwk)
            try {
                val expectedKid = jwk["kid"]!!.jsonPrimitive.content
                // Verify RFC 9964 Section 3.2 AKP JWK thumbprint includes the JWK's 'alg'
                val thumbprint = pub.toJwkThumbprint(Algorithm.SHA256, vec.alg).toBase64Url()
                assertEquals(expectedKid, thumbprint, "AKP JWK thumbprint mismatch for ${vec.alg.joseAlgorithmIdentifier}")
                assertEquals(priv.publicKey, pub)

                val key = kemAsymmetricKey(priv)

                // 1. Compact JWE
                val compactRes = JsonWebEncryption.decryptRaw(vec.compact, key)
                assertEquals(
                    expectedAppendixAPlaintext,
                    compactRes.plaintext.decodeToString(),
                    "Compact plaintext mismatch for ${vec.alg.joseAlgorithmIdentifier}",
                )
                assertEquals(
                    vec.alg.joseAlgorithmIdentifier,
                    compactRes.joseHeader["alg"]!!.jsonPrimitive.content,
                )
                if (vec.alg.isJoseHpkeIntegrated) {
                    assertNull(compactRes.joseHeader["enc"])
                } else {
                    assertEquals("A256GCM", compactRes.joseHeader["enc"]!!.jsonPrimitive.content)
                }
                assertNull(compactRes.aad)
                assertEquals(expectedKid, compactRes.joseHeader["kid"]!!.jsonPrimitive.content)

                // 2. Flattened JSON JWE (String & JsonObject) with AAD
                val flatRes = JsonWebEncryption.decryptJson(vec.flattenedJson, key)
                assertEquals(
                    expectedAppendixAPlaintext,
                    flatRes.plaintext.decodeToString(),
                    "Flattened plaintext mismatch for ${vec.alg.joseAlgorithmIdentifier}",
                )
                assertEquals(expectedAppendixAAad, flatRes.aad)
                assertEquals(
                    vec.alg.joseAlgorithmIdentifier,
                    flatRes.joseHeader["alg"]!!.jsonPrimitive.content,
                )
                assertEquals(expectedKid, flatRes.joseHeader["kid"]!!.jsonPrimitive.content)

                val flatObjRes = JsonWebEncryption.decryptJson(
                    Json.decodeFromString(JsonObject.serializer(), vec.flattenedJson),
                    key,
                )
                assertEquals(flatRes.plaintext, flatObjRes.plaintext)
                assertEquals(expectedAppendixAAad, flatObjRes.aad)
                testedCount++
            } finally {
                priv.close()
            }
        }
        if (Crypto.provider.startsWith("JCA:")) {
            assertEquals(10, testedCount, "All 10 PQ/PQT Appendix A vectors must run on JVM/Android JCA")
        }
    }

    @Test
    fun testRoundTripAllPqPqtAlgorithmsAndModes() = runTest {
        val allPqAlgs = listOf(
            Algorithm.HPKE_8,
            Algorithm.HPKE_8_KE,
            Algorithm.HPKE_9,
            Algorithm.HPKE_9_KE,
            Algorithm.HPKE_10,
            Algorithm.HPKE_10_KE,
            Algorithm.HPKE_12,
            Algorithm.HPKE_12_KE,
            Algorithm.HPKE_13,
            Algorithm.HPKE_13_KE,
        )
        val payload = "Quantum-resistant JOSE-HPKE payload with repeated repeated repeated text".encodeToByteString()
        val info = "openid4vp-pq-session-info".encodeToByteString()
        val aad = "pq-aad".encodeToByteString()
        val pskKey = SecretKey(ByteArray(32) { (it + 0x21).toByte() })
        val psk = JsonWebEncryption.Psk("pq-psk-1".encodeToByteString(), pskKey)

        try {
            for (alg in allPqAlgs) {
                if (!isAlgSupported(alg)) {
                    continue
                }
                assertTrue(alg.isJoseHpke)
                assertTrue(alg.isJoseHpkeQuantumResistant)
                val priv = createKeyPairForPqHpkeAlg(alg)
                val key = kemAsymmetricKey(priv)
                val encAlg = if (alg.isJoseHpkeKeyEncryption) Algorithm.A256GCM else null
                try {
                    // Compact mode_base + info
                    val compact = JsonWebEncryption.encryptHpke(
                        plaintext = payload,
                        recipientPublicKey = priv.publicKey,
                        alg = alg,
                        encAlg = encAlg,
                        kid = "kid-${alg.joseAlgorithmIdentifier}",
                        info = info,
                    )
                    val decCompact = JsonWebEncryption.decryptRaw(
                        jwe = compact,
                        recipientKey = key,
                        info = info,
                        allowedAlgAlgorithms = setOf(alg),
                    )
                    assertEquals(payload, decCompact.plaintext)
                    assertEquals(
                        alg.joseAlgorithmIdentifier,
                        decCompact.joseHeader["alg"]!!.jsonPrimitive.content,
                    )
                    assertEquals(
                        encAlg?.joseAlgorithmIdentifier,
                        decCompact.joseHeader["enc"]?.jsonPrimitive?.content,
                    )
                    assertEquals(
                        "kid-${alg.joseAlgorithmIdentifier}",
                        decCompact.joseHeader["kid"]!!.jsonPrimitive.content,
                    )

                    // Compact mode_psk + zip=DEF
                    val compactPsk = JsonWebEncryption.encryptHpke(
                        plaintext = payload,
                        recipientPublicKey = priv.publicKey,
                        alg = alg,
                        encAlg = encAlg,
                        psk = psk,
                        info = info,
                        compressionLevel = 6,
                    )
                    val decPsk = JsonWebEncryption.decryptRaw(
                        jwe = compactPsk,
                        recipientKey = key,
                        psk = psk,
                        requirePsk = true,
                        info = info,
                    )
                    assertEquals(payload, decPsk.plaintext)
                    assertEquals(
                        psk.id.toBase64Url(),
                        decPsk.joseHeader["psk_id"]!!.jsonPrimitive.content,
                    )

                    // Flattened JSON + AAD
                    val flattened = JsonWebEncryption.encryptFlattenedJson(
                        plaintext = payload,
                        recipientPublicKey = priv.publicKey,
                        alg = alg,
                        encAlg = encAlg,
                        aad = aad,
                        info = info,
                    )
                    val decFlat = JsonWebEncryption.decryptJson(flattened, key, info = info)
                    assertEquals(payload, decFlat.plaintext)
                    assertEquals(aad, decFlat.aad)
                } finally {
                    priv.close()
                }
            }
        } finally {
            pskKey.close()
        }
    }

    @Test
    fun testMultiRecipientPqPqtAndSoftwareSecureArea() = runTest {
        val keAlgs = listOf(
            Algorithm.HPKE_8_KE,
            Algorithm.HPKE_9_KE,
            Algorithm.HPKE_10_KE,
            Algorithm.HPKE_12_KE,
            Algorithm.HPKE_13_KE,
        ).filter { isAlgSupported(it) }
        if (keAlgs.size < 2) {
            return@runTest
        }
        val keys = keAlgs.map { alg -> alg to createKeyPairForPqHpkeAlg(alg) }
        try {
            val payload = "multi-recipient-pq-pqt".encodeToByteString()
            val recipients = keys.mapIndexed { idx, (alg, priv) ->
                JsonWebEncryption.Recipient(
                    algorithm = alg,
                    publicKey = priv.publicKey,
                    kid = "pq-rcpt-$idx",
                )
            }
            val general = JsonWebEncryption.encryptGeneralJson(
                plaintext = payload,
                encAlg = Algorithm.A256GCM,
                recipients = recipients,
                aad = "pq-multi-aad".encodeToByteString(),
            )
            // Every PQ/PQT recipient can decrypt individually and together
            for ((idx, pair) in keys.withIndex()) {
                val (alg, priv) = pair
                val res = JsonWebEncryption.decryptJson(general, kemAsymmetricKey(priv))
                assertEquals(payload, res.plaintext)
                assertEquals(alg.joseAlgorithmIdentifier, res.joseHeader["alg"]!!.jsonPrimitive.content)
                assertEquals("pq-rcpt-$idx", res.joseHeader["kid"]!!.jsonPrimitive.content)
                assertEquals(idx, res.recipientIndex)
            }
            val allRes = JsonWebEncryption.decryptJson(general, keys.map { kemAsymmetricKey(it.second) })
            assertEquals(payload, allRes.plaintext)
            assertEquals(keys.size, allRes.recipientStatuses.size)
            assertTrue(allRes.recipientStatuses.all { it.succeeded })
        } finally {
            keys.forEach { it.second.close() }
        }

        // SoftwareSecureArea-backed ML-KEM and Hybrid KEM keys (including passphrase-locked)
        val sa = SoftwareSecureArea.create(EphemeralStorage())
        for ((alg, kemAlg) in listOf(
            Algorithm.HPKE_8 to Algorithm.MLKEM768_P256,
            Algorithm.HPKE_12 to Algorithm.ML_KEM_768,
        )) {
            if (!isAlgSupported(alg) || kemAlg !in sa.supportedAlgorithms) {
                continue
            }
            val alias = "sa_pq_${alg.name}"
            sa.createKey(
                alias,
                SoftwareCreateKeySettings.Builder()
                    .setAlgorithm(kemAlg)
                    .setPassphraseRequired(true, "secret", null)
                    .build(),
            )
            val keyInfo = sa.getKeyInfo(alias)
            val jwe = JsonWebEncryption.encryptHpke(
                plaintext = "secure-area-pq".encodeToByteString(),
                recipientPublicKey = keyInfo.publicKey,
                alg = alg,
            )
            val saKey = AsymmetricKey.AnonymousSecureAreaBased(alias, sa, keyInfo)
            assertFailsWith<KeyLockedException> {
                JsonWebEncryption.decryptRaw(jwe, saKey)
            }
            val dec = withContext(
                object : KeyUnlockDataProvider {
                    override suspend fun getKeyUnlockData(
                        secureArea: SecureArea,
                        alias: String,
                        algorithm: Algorithm,
                        unlockReason: Reason,
                    ): KeyUnlockData = SoftwareKeyUnlockData(sa, alias, "secret")
                }
            ) {
                JsonWebEncryption.decryptRaw(jwe, saKey)
            }
            assertEquals("secure-area-pq", dec.plaintext.decodeToString())
        }
    }

    @Test
    fun testQuantumResistanceMixingAndNegativeCases() = runTest {
        if (!isAlgSupported(Algorithm.HPKE_8_KE) || !isAlgSupported(Algorithm.HPKE_12_KE)) {
            return@runTest
        }
        val ecPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val hybPriv = Crypto.createHybridKemPrivateKey(Algorithm.MLKEM768_P256)
        val mlPriv = Crypto.createMlKemPrivateKey(Algorithm.ML_KEM_768)
        val ecKey = AsymmetricKey.anonymous(ecPriv, Algorithm.ECDH_P256)
        val hybKey = AsymmetricKey.anonymous(hybPriv, Algorithm.MLKEM768_P256)
        val mlKey = AsymmetricKey.anonymous(mlPriv, Algorithm.ML_KEM_768)
        val payload = "secret".encodeToByteString()

        try {
            // 1. Mixing PQ/PQT with classical HPKE in encryptGeneralJson MUST fail (draft Section 5)
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.encryptGeneralJson(
                    plaintext = payload,
                    encAlg = Algorithm.A256GCM,
                    recipients = listOf(
                        JsonWebEncryption.Recipient(Algorithm.HPKE_8_KE, hybPriv.publicKey),
                        JsonWebEncryption.Recipient(Algorithm.HPKE_0_KE, ecPriv.publicKey),
                    ),
                )
            }

            // 2. Mixing PQ/PQT with classical recipients in received General JSON MUST fail on decrypt
            val validPqGeneral = JsonWebEncryption.encryptGeneralJson(
                plaintext = payload,
                encAlg = Algorithm.A256GCM,
                recipients = listOf(
                    JsonWebEncryption.Recipient(Algorithm.HPKE_8_KE, hybPriv.publicKey),
                    JsonWebEncryption.Recipient(Algorithm.HPKE_12_KE, mlPriv.publicKey),
                ),
            )
            for (classicalAlg in listOf(
                "HPKE-0-KE",
                "ECDH-ES",
                "ECDH-ES+A256KW",
                "ECDH-1PU+A256KW",
                "RSA-OAEP-256",
                "A128KW",
                "A192KW",
                "A128GCMKW",
                "PBES2-HS256+A128KW",
                "dir",
                "CUSTOM-UNKNOWN-ALG",
                null,
            )) {
                val mixed = buildJsonObject {
                    validPqGeneral.forEach { (k, v) -> if (k != "recipients") put(k, v) }
                    put("recipients", buildJsonArray {
                        validPqGeneral["recipients"]!!.jsonArray.forEach { add(it) }
                        add(buildJsonObject {
                            put(
                                "header",
                                buildJsonObject {
                                    classicalAlg?.let { put("alg", it) }
                                },
                            )
                            put("encrypted_key", ByteString(ByteArray(32)).toBase64Url())
                        })
                    })
                }
                assertFailsWith<IllegalArgumentException>(
                    "Mixing PQ/PQT with ${classicalAlg ?: "<missing alg>"} must be rejected"
                ) {
                    JsonWebEncryption.decryptJson(mixed, hybKey)
                }
                assertFailsWith<IllegalArgumentException>(
                    "Mixing PQ/PQT with ${classicalAlg ?: "<missing alg>"} must be rejected (String overload)"
                ) {
                    JsonWebEncryption.decryptJson(Json.encodeToString(mixed), listOf(hybKey, mlKey))
                }
            }

            // 3. Key-type & algorithm mismatches rejected on encrypt
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.encryptHpke(payload, ecPriv.publicKey, Algorithm.HPKE_8)
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.encryptHpke(payload, ecPriv.publicKey, Algorithm.HPKE_12)
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.encryptHpke(payload, hybPriv.publicKey, Algorithm.HPKE_0)
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.encryptHpke(payload, hybPriv.publicKey, Algorithm.HPKE_9)
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.encryptHpke(payload, hybPriv.publicKey, Algorithm.HPKE_12)
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.encryptHpke(payload, mlPriv.publicKey, Algorithm.HPKE_8)
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.encryptHpke(payload, mlPriv.publicKey, Algorithm.HPKE_13)
            }

            // 4. Incompatible alg rejected in AKP toJwkThumbprint and PublicKey.fromJwk / PrivateKey.fromJwk
            assertFailsWith<IllegalArgumentException> {
                hybPriv.publicKey.toJwkThumbprint(Algorithm.SHA256, Algorithm.HPKE_9)
            }
            assertFailsWith<IllegalArgumentException> {
                mlPriv.publicKey.toJwkThumbprint(Algorithm.SHA256, Algorithm.HPKE_13)
            }
            assertFailsWith<IllegalArgumentException> {
                mlPriv.publicKey.toJwkThumbprint(Algorithm.SHA256, Algorithm.HPKE_0)
            }
            val wrongAlgAkp = buildJsonObject {
                hybPriv.publicKey.toJwk().forEach { (k, v) -> put(k, v) }
                put("alg", "HPKE-0")
            }
            assertFailsWith<IllegalArgumentException> { PublicKey.fromJwk(wrongAlgAkp) }

            // 5. Wrong info, wrong key, tampered ciphertext, mode_base downgrade fail closed
            val jweHyb = JsonWebEncryption.encryptHpke(
                plaintext = payload,
                recipientPublicKey = hybPriv.publicKey,
                alg = Algorithm.HPKE_8,
                info = "good-info".encodeToByteString(),
            )
            assertFailsWith<IllegalStateException> {
                JsonWebEncryption.decryptRaw(jweHyb, hybKey, info = "wrong-info".encodeToByteString())
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decryptRaw(jweHyb, ecKey, info = "good-info".encodeToByteString())
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decryptRaw(jweHyb, mlKey, info = "good-info".encodeToByteString())
            }
            val pskKey = SecretKey(ByteArray(32) { 7 })
            try {
                val psk = JsonWebEncryption.Psk("id".encodeToByteString(), pskKey)
                assertFailsWith<IllegalArgumentException> {
                    JsonWebEncryption.decryptRaw(
                        jweHyb, hybKey, psk = psk, requirePsk = true, info = "good-info".encodeToByteString()
                    )
                }
            } finally {
                pskKey.close()
            }

            // 6. Verify classical algorithm is NOT marked quantum-resistant
            assertFalse(Algorithm.HPKE_0.isJoseHpkeQuantumResistant)
            assertFalse(Algorithm.HPKE_7_KE.isJoseHpkeQuantumResistant)
            assertFalse(Algorithm.ECDH_ES.isJoseHpkeQuantumResistant)
            assertNotNull(Algorithm.HPKE_8.hpkeCipherSuite)
        } finally {
            ecPriv.close()
            hybPriv.close()
            mlPriv.close()
        }
    }
}
