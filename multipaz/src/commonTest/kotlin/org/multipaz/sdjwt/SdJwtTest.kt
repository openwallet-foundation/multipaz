package org.multipaz.sdjwt

import kotlinx.coroutines.test.runTest
import kotlin.time.Clock
import kotlin.time.Instant
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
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
import kotlinx.serialization.json.putJsonObject
import org.multipaz.asn1.ASN1Integer
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.EcPublicKeyDoubleCoordinate
import org.multipaz.crypto.JsonWebEncryption
import org.multipaz.crypto.JsonWebSignature
import org.multipaz.crypto.RsaPublicKey
import org.multipaz.crypto.SignatureVerificationException
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.sdjwt.DisclosureMetadata.Companion.listOfArrayDisclosures
import org.multipaz.sdjwt.credential.KeylessSdJwtVcCredential
import org.multipaz.document.DocumentStore
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.storage.ephemeral.EphemeralStorage
import kotlinx.io.bytestring.decodeToString
import kotlinx.io.bytestring.encodeToByteString
import org.multipaz.util.DEFAULT_MAX_JSON_DEPTH
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import org.multipaz.util.toHex
import org.multipaz.webtoken.buildJwt
import org.multipaz.webtoken.validateJwt
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.days

class SdJwtTest {
    companion object {

        @OptIn(ExperimentalSerializationApi::class)
        val prettyJson = Json {
            prettyPrint = true
            prettyPrintIndent = "  "
        }

        fun prettyPrintDisclosures(disclosures: List<String>): String {
            return prettyJson.encodeToString(
                disclosures.map {
                    Json.decodeFromString(
                        JsonArray.serializer(),
                        it.fromBase64Url().decodeToString()
                    ).jsonArray
                }
            )
        }

        // From SD-JWT RFC Appendix A.5
        val sdJwtRfcIssuerKey = EcPublicKey.fromJwk(
            Json.decodeFromString(
                JsonObject.serializer(),
                """
                   {
                     "kty": "EC",
                     "crv": "P-256",
                     "x": "b28d4MwZMjw8-00CG4xfnn9SLMVMM19SlqZpVb_uNtQ",
                     "y": "Xv5zWwuoaTgdS6hV43yI6gBwTnjukmFQQnJ_kCxzqk8"
                   }
            """.trimIndent()
            )
        )

        val sdJwtRfcSection51SdJwtCompactSerialization =
            """
               eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImV4YW1wbGUrc2Qtand0In0.eyJfc2QiOiBb
               IkNyUWU3UzVrcUJBSHQtbk1ZWGdjNmJkdDJTSDVhVFkxc1VfTS1QZ2tqUEkiLCAiSnpZ
               akg0c3ZsaUgwUjNQeUVNZmVadTZKdDY5dTVxZWhabzdGN0VQWWxTRSIsICJQb3JGYnBL
               dVZ1Nnh5bUphZ3ZrRnNGWEFiUm9jMkpHbEFVQTJCQTRvN2NJIiwgIlRHZjRvTGJnd2Q1
               SlFhSHlLVlFaVTlVZEdFMHc1cnREc3JaemZVYW9tTG8iLCAiWFFfM2tQS3QxWHlYN0tB
               TmtxVlI2eVoyVmE1TnJQSXZQWWJ5TXZSS0JNTSIsICJYekZyendzY002R242Q0pEYzZ2
               Vks4QmtNbmZHOHZPU0tmcFBJWmRBZmRFIiwgImdiT3NJNEVkcTJ4Mkt3LXc1d1BFemFr
               b2I5aFYxY1JEMEFUTjNvUUw5Sk0iLCAianN1OXlWdWx3UVFsaEZsTV8zSmx6TWFTRnpn
               bGhRRzBEcGZheVF3TFVLNCJdLCAiaXNzIjogImh0dHBzOi8vaXNzdWVyLmV4YW1wbGUu
               Y29tIiwgImlhdCI6IDE2ODMwMDAwMDAsICJleHAiOiAxODgzMDAwMDAwLCAic3ViIjog
               InVzZXJfNDIiLCAibmF0aW9uYWxpdGllcyI6IFt7Ii4uLiI6ICJwRm5kamtaX1ZDem15
               VGE2VWpsWm8zZGgta284YUlLUWM5RGxHemhhVllvIn0sIHsiLi4uIjogIjdDZjZKa1B1
               ZHJ5M2xjYndIZ2VaOGtoQXYxVTFPU2xlclAwVmtCSnJXWjAifV0sICJfc2RfYWxnIjog
               InNoYS0yNTYiLCAiY25mIjogeyJqd2siOiB7Imt0eSI6ICJFQyIsICJjcnYiOiAiUC0y
               NTYiLCAieCI6ICJUQ0FFUjE5WnZ1M09IRjRqNFc0dmZTVm9ISVAxSUxpbERsczd2Q2VH
               ZW1jIiwgInkiOiAiWnhqaVdXYlpNUUdIVldLVlE0aGJTSWlyc1ZmdWVjQ0U2dDRqVDlG
               MkhaUSJ9fX0.1wnNkOyAsH74SYPZkhz96PS5lzhYiTwlvWBF7iULXanW0VIK--EXM1Hr
               cAQyvurivQvbHQu7NMoq1_8CVnM0pw~WyIyR0xDNDJzS1F2ZUNmR2ZyeU5STjl3IiwgI
               mdpdmVuX25hbWUiLCAiSm9obiJd~WyJlbHVWNU9nM2dTTklJOEVZbnN4QV9BIiwgImZh
               bWlseV9uYW1lIiwgIkRvZSJd~WyI2SWo3dE0tYTVpVlBHYm9TNXRtdlZBIiwgImVtYWl
               sIiwgImpvaG5kb2VAZXhhbXBsZS5jb20iXQ~WyJlSThaV205UW5LUHBOUGVOZW5IZGhR
               IiwgInBob25lX251bWJlciIsICIrMS0yMDItNTU1LTAxMDEiXQ~WyJRZ19PNjR6cUF4Z
               TQxMmExMDhpcm9BIiwgInBob25lX251bWJlcl92ZXJpZmllZCIsIHRydWVd~WyJBSngt
               MDk1VlBycFR0TjRRTU9xUk9BIiwgImFkZHJlc3MiLCB7InN0cmVldF9hZGRyZXNzIjog
               IjEyMyBNYWluIFN0IiwgImxvY2FsaXR5IjogIkFueXRvd24iLCAicmVnaW9uIjogIkFu
               eXN0YXRlIiwgImNvdW50cnkiOiAiVVMifV0~WyJQYzMzSk0yTGNoY1VfbEhnZ3ZfdWZR
               IiwgImJpcnRoZGF0ZSIsICIxOTQwLTAxLTAxIl0~WyJHMDJOU3JRZmpGWFE3SW8wOXN5
               YWpBIiwgInVwZGF0ZWRfYXQiLCAxNTcwMDAwMDAwXQ~WyJsa2x4RjVqTVlsR1RQVW92T
               U5JdkNBIiwgIlVTIl0~WyJuUHVvUW5rUkZxM0JJZUFtN0FuWEZBIiwgIkRFIl0~
            """.replace("\\s".toRegex(), "")

        val sdJwtRfcAppendixA1SdJwtCompactSerialization =
            """
                eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImV4YW1wbGUrc2Qtand0In0.eyJfc2QiOiBb
                IkM5aW5wNllvUmFFWFI0Mjd6WUpQN1FyazFXSF84YmR3T0FfWVVyVW5HUVUiLCAiS3Vl
                dDF5QWEwSElRdlluT1ZkNTloY1ZpTzlVZzZKMmtTZnFZUkJlb3d2RSIsICJNTWxkT0ZG
                ekIyZDB1bWxtcFRJYUdlcmhXZFVfUHBZZkx2S2hoX2ZfOWFZIiwgIlg2WkFZT0lJMnZQ
                TjQwVjd4RXhad1Z3ejd5Um1MTmNWd3Q1REw4Ukx2NGciLCAiWTM0em1JbzBRTExPdGRN
                cFhHd2pCZ0x2cjE3eUVoaFlUMEZHb2ZSLWFJRSIsICJmeUdwMFdUd3dQdjJKRFFsbjFs
                U2lhZW9iWnNNV0ExMGJRNTk4OS05RFRzIiwgIm9tbUZBaWNWVDhMR0hDQjB1eXd4N2ZZ
                dW8zTUhZS08xNWN6LVJaRVlNNVEiLCAiczBCS1lzTFd4UVFlVTh0VmxsdE03TUtzSVJU
                ckVJYTFQa0ptcXhCQmY1VSJdLCAiaXNzIjogImh0dHBzOi8vaXNzdWVyLmV4YW1wbGUu
                Y29tIiwgImlhdCI6IDE2ODMwMDAwMDAsICJleHAiOiAxODgzMDAwMDAwLCAiYWRkcmVz
                cyI6IHsiX3NkIjogWyI2YVVoelloWjdTSjFrVm1hZ1FBTzN1MkVUTjJDQzFhSGhlWnBL
                bmFGMF9FIiwgIkF6TGxGb2JrSjJ4aWF1cFJFUHlvSnotOS1OU2xkQjZDZ2pyN2ZVeW9I
                emciLCAiUHp6Y1Z1MHFiTXVCR1NqdWxmZXd6a2VzRDl6dXRPRXhuNUVXTndrclEtayIs
                ICJiMkRrdzBqY0lGOXJHZzhfUEY4WmN2bmNXN3p3Wmo1cnlCV3ZYZnJwemVrIiwgImNQ
                WUpISVo4VnUtZjlDQ3lWdWIyVWZnRWs4anZ2WGV6d0sxcF9KbmVlWFEiLCAiZ2xUM2hy
                U1U3ZlNXZ3dGNVVEWm1Xd0JUdzMyZ25VbGRJaGk4aEdWQ2FWNCIsICJydkpkNmlxNlQ1
                ZWptc0JNb0d3dU5YaDlxQUFGQVRBY2k0MG9pZEVlVnNBIiwgInVOSG9XWWhYc1poVkpD
                TkUyRHF5LXpxdDd0NjlnSkt5NVFhRnY3R3JNWDQiXX0sICJfc2RfYWxnIjogInNoYS0y
                NTYifQ.l22li-9g1583A-ss1GRBME-o07KC1fD7gu4i5447y-m8RWVyxHxgcpfM2qb50
                OVSQ9maksoaAO9RfWQv7Uf61Q~WyJHMDJOU3JRZmpGWFE3SW8wOXN5YWpBIiwgInJlZ2
                lvbiIsICJcdTZlMmZcdTUzM2EiXQ~WyJsa2x4RjVqTVlsR1RQVW92TU5JdkNBIiwgImN
                vdW50cnkiLCAiSlAiXQ~
        """.replace("\\s".toRegex(), "")

        val sdJwtRfcAppendixA2SdJwtCompactSerialization =
            """
                eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImV4YW1wbGUrc2Qtand0In0.eyJfc2QiOiBb
                Ii1hU3puSWQ5bVdNOG9jdVFvbENsbHN4VmdncTEtdkhXNE90bmhVdFZtV3ciLCAiSUti
                cllObjN2QTdXRUZyeXN2YmRCSmpERFVfRXZRSXIwVzE4dlRScFVTZyIsICJvdGt4dVQx
                NG5CaXd6TkozTVBhT2l0T2w5cFZuWE9hRUhhbF94a3lOZktJIl0sICJpc3MiOiAiaHR0
                cHM6Ly9pc3N1ZXIuZXhhbXBsZS5jb20iLCAiaWF0IjogMTY4MzAwMDAwMCwgImV4cCI6
                IDE4ODMwMDAwMDAsICJ2ZXJpZmllZF9jbGFpbXMiOiB7InZlcmlmaWNhdGlvbiI6IHsi
                X3NkIjogWyI3aDRVRTlxU2N2REtvZFhWQ3VvS2ZLQkpwVkJmWE1GX1RtQUdWYVplM1Nj
                IiwgInZUd2UzcmFISUZZZ0ZBM3hhVUQyYU14Rno1b0RvOGlCdTA1cUtsT2c5THciXSwg
                InRydXN0X2ZyYW1ld29yayI6ICJkZV9hbWwiLCAiZXZpZGVuY2UiOiBbeyIuLi4iOiAi
                dFlKMFREdWN5WlpDUk1iUk9HNHFSTzV2a1BTRlJ4RmhVRUxjMThDU2wzayJ9XX0sICJj
                bGFpbXMiOiB7Il9zZCI6IFsiUmlPaUNuNl93NVpIYWFka1FNcmNRSmYwSnRlNVJ3dXJS
                czU0MjMxRFRsbyIsICJTXzQ5OGJicEt6QjZFYW5mdHNzMHhjN2NPYW9uZVJyM3BLcjdO
                ZFJtc01vIiwgIldOQS1VTks3Rl96aHNBYjlzeVdPNklJUTF1SGxUbU9VOHI4Q3ZKMGNJ
                TWsiLCAiV3hoX3NWM2lSSDliZ3JUQkppLWFZSE5DTHQtdmpoWDFzZC1pZ09mXzlsayIs
                ICJfTy13SmlIM2VuU0I0Uk9IbnRUb1FUOEptTHR6LW1oTzJmMWM4OVhvZXJRIiwgImh2
                RFhod21HY0pRc0JDQTJPdGp1TEFjd0FNcERzYVUwbmtvdmNLT3FXTkUiXX19LCAiX3Nk
                X2FsZyI6ICJzaGEtMjU2In0.1Ab2YOOWW_vxIOoeDzW1hvRYCaR4-yxerH7t9I0RqNcr
                xQrOiOt9_z7wch_nNHG2BAvkNkDGW5nW1OZZUkkGtA~WyIyR0xDNDJzS1F2ZUNmR2Zye
                U5STjl3IiwgInRpbWUiLCAiMjAxMi0wNC0yM1QxODoyNVoiXQ~WyJQYzMzSk0yTGNoY1
                VfbEhnZ3ZfdWZRIiwgeyJfc2QiOiBbIjl3cGpWUFd1RDdQSzBuc1FETDhCMDZsbWRnVj
                NMVnliaEh5ZFFwVE55TEkiLCAiRzVFbmhPQU9vVTlYXzZRTU52ekZYanBFQV9SYy1BRX
                RtMWJHX3djYUtJayIsICJJaHdGcldVQjYzUmNacTl5dmdaMFhQYzdHb3doM08ya3FYZU
                JJc3dnMUI0IiwgIldweFE0SFNvRXRjVG1DQ0tPZURzbEJfZW11Y1lMejJvTzhvSE5yMW
                JFVlEiXX1d~WyJlSThaV205UW5LUHBOUGVOZW5IZGhRIiwgIm1ldGhvZCIsICJwaXBwI
                l0~WyJHMDJOU3JRZmpGWFE3SW8wOXN5YWpBIiwgImdpdmVuX25hbWUiLCAiTWF4Il0~W
                yJsa2x4RjVqTVlsR1RQVW92TU5JdkNBIiwgImZhbWlseV9uYW1lIiwgIk1cdTAwZmNsb
                GVyIl0~WyJ5MXNWVTV3ZGZKYWhWZGd3UGdTN1JRIiwgImFkZHJlc3MiLCB7ImxvY2Fsa
                XR5IjogIk1heHN0YWR0IiwgInBvc3RhbF9jb2RlIjogIjEyMzQ0IiwgImNvdW50cnkiO
                iAiREUiLCAic3RyZWV0X2FkZHJlc3MiOiAiV2VpZGVuc3RyYVx1MDBkZmUgMjIifV0~
        """.replace("\\s".toRegex(), "")

        val sdJwtRfcAppendixA3SdJwtCompactSerialization =
            """
               eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImRjK3NkLWp3dCJ9.eyJfc2QiOiBbIjBIWm1
               uU0lQejMzN2tTV2U3QzM0bC0tODhnekppLWVCSjJWel9ISndBVGciLCAiMUNybjAzV21
               VZVJXcDR6d1B2dkNLWGw5WmFRcC1jZFFWX2dIZGFHU1dvdyIsICIycjAwOWR6dkh1VnJ
               XclJYVDVrSk1tSG5xRUhIbldlME1MVlp3OFBBVEI4IiwgIjZaTklTRHN0NjJ5bWxyT0F
               rYWRqZEQ1WnVsVDVBMjk5Sjc4U0xoTV9fT3MiLCAiNzhqZzc3LUdZQmVYOElRZm9FTFB
               5TDBEWVBkbWZabzBKZ1ZpVjBfbEtDTSIsICI5MENUOEFhQlBibjVYOG5SWGtlc2p1MWk
               wQnFoV3FaM3dxRDRqRi1xREdrIiwgIkkwMGZjRlVvRFhDdWNwNXl5MnVqcVBzc0RWR2F
               XTmlVbGlOel9hd0QwZ2MiLCAiS2pBWGdBQTlONVdIRUR0UkloNHU1TW4xWnNXaXhoaFd
               BaVgtQTRRaXdnQSIsICJMYWk2SVU2ZDdHUWFnWFI3QXZHVHJuWGdTbGQzejhFSWdfZnY
               zZk9aMVdnIiwgIkxlemphYlJxaVpPWHpFWW1WWmY4Uk1pOXhBa2QzX00xTFo4VTdFNHM
               zdTQiLCAiUlR6M3FUbUZOSGJwV3JyT01aUzQxRjQ3NGtGcVJ2M3ZJUHF0aDZQVWhsTSI
               sICJXMTRYSGJVZmZ6dVc0SUZNanBTVGIxbWVsV3hVV2Y0Tl9vMmxka2tJcWM4IiwgIld
               UcEk3UmNNM2d4WnJ1UnBYemV6U2JrYk9yOTNQVkZ2V3g4d29KM2oxY0UiLCAiX29oSlZ
               JUUlCc1U0dXBkTlM0X3c0S2IxTUhxSjBMOXFMR3NoV3E2SlhRcyIsICJ5NTBjemMwSVN
               DaHlfYnNiYTFkTW9VdUFPUTVBTW1PU2ZHb0VlODF2MUZVIl0sICJpc3MiOiAiaHR0cHM
               6Ly9waWQtaXNzdWVyLmJ1bmQuZGUuZXhhbXBsZSIsICJpYXQiOiAxNjgzMDAwMDAwLCA
               iZXhwIjogMTg4MzAwMDAwMCwgInZjdCI6ICJ1cm46ZXVkaTpwaWQ6ZGU6MSIsICJfc2R
               fYWxnIjogInNoYS0yNTYiLCAiY25mIjogeyJqd2siOiB7Imt0eSI6ICJFQyIsICJjcnY
               iOiAiUC0yNTYiLCAieCI6ICJUQ0FFUjE5WnZ1M09IRjRqNFc0dmZTVm9ISVAxSUxpbER
               sczd2Q2VHZW1jIiwgInkiOiAiWnhqaVdXYlpNUUdIVldLVlE0aGJTSWlyc1ZmdWVjQ0U
               2dDRqVDlGMkhaUSJ9fX0.jZdt97QHNbJlmVF-2B1ZDc0HbkZW8QkO2aId2dL3LaZMSlF
               3axe8V8lXH4eC3F8WI0-_Zb7SpPTnhaXQoP9AVQ~WyIyR0xDNDJzS1F2ZUNmR2ZyeU5S
               Tjl3IiwgImdpdmVuX25hbWUiLCAiRXJpa2EiXQ~WyJlbHVWNU9nM2dTTklJOEVZbnN4Q
               V9BIiwgImZhbWlseV9uYW1lIiwgIk11c3Rlcm1hbm4iXQ~WyI2SWo3dE0tYTVpVlBHYm
               9TNXRtdlZBIiwgImJpcnRoZGF0ZSIsICIxOTYzLTA4LTEyIl0~WyJlSThaV205UW5LUH
               BOUGVOZW5IZGhRIiwgInN0cmVldF9hZGRyZXNzIiwgIkhlaWRlc3RyYVx1MDBkZmUgMT
               ciXQ~WyJRZ19PNjR6cUF4ZTQxMmExMDhpcm9BIiwgImxvY2FsaXR5IiwgIktcdTAwZjZ
               sbiJd~WyJBSngtMDk1VlBycFR0TjRRTU9xUk9BIiwgInBvc3RhbF9jb2RlIiwgIjUxMT
               Q3Il0~WyJQYzMzSk0yTGNoY1VfbEhnZ3ZfdWZRIiwgImNvdW50cnkiLCAiREUiXQ~WyJ
               HMDJOU3JRZmpGWFE3SW8wOXN5YWpBIiwgImFkZHJlc3MiLCB7Il9zZCI6IFsiQUxaRVJ
               zU241V05pRVhkQ2tzVzhJNXFRdzNfTnBBblJxcFNBWkR1ZGd3OCIsICJEX19XX3VZY3Z
               SejN0dlVuSUp2QkRIaVRjN0NfX3FIZDB4Tkt3SXNfdzlrIiwgImVCcENYVTFKNWRoSDJ
               nNHQ4UVlOVzVFeFM5QXhVVmJsVW9kb0xZb1BobzAiLCAieE9QeTktZ0pBTEs2VWJXS0Z
               MUjg1Y09CeVVEM0FiTndGZzNJM1lmUUVfSSJdfV0~WyJsa2x4RjVqTVlsR1RQVW92TU5
               JdkNBIiwgIm5hdGlvbmFsaXRpZXMiLCBbIkRFIl1d~WyJuUHVvUW5rUkZxM0JJZUFtN0
               FuWEZBIiwgInNleCIsIDJd~WyI1YlBzMUlxdVpOYTBoa2FGenp6Wk53IiwgImJpcnRoX
               2ZhbWlseV9uYW1lIiwgIkdhYmxlciJd~WyI1YTJXMF9OcmxFWnpmcW1rXzdQcS13Iiwg
               ImxvY2FsaXR5IiwgIkJlcmxpbiJd~WyJ5MXNWVTV3ZGZKYWhWZGd3UGdTN1JRIiwgImN
               vdW50cnkiLCAiREUiXQ~WyJIYlE0WDhzclZXM1FEeG5JSmRxeU9BIiwgInBsYWNlX29m
               X2JpcnRoIiwgeyJfc2QiOiBbIktVVmlhYUxuWTVqU01MOTBHMjlPT0xFTlBiYlhmaFNq
               U1BNalphR2t4QUUiLCAiWWJzVDBTNzZWcVhDVnNkMWpVU2x3S1BEZ21BTGVCMXVaY2xG
               SFhmLVVTUSJdfV0~WyJDOUdTb3VqdmlKcXVFZ1lmb2pDYjFBIiwgIjEyIiwgdHJ1ZV0~
               WyJreDVrRjE3Vi14MEptd1V4OXZndnR3IiwgIjE0IiwgdHJ1ZV0~WyJIM28xdXN3UDc2
               MEZpMnllR2RWQ0VRIiwgIjE2IiwgdHJ1ZV0~WyJPQktsVFZsdkxnLUFkd3FZR2JQOFpB
               IiwgIjE4IiwgdHJ1ZV0~WyJNMEpiNTd0NDF1YnJrU3V5ckRUM3hBIiwgIjIxIiwgdHJ1
               ZV0~WyJEc210S05ncFY0ZEFIcGpyY2Fvc0F3IiwgIjY1IiwgZmFsc2Vd~WyJlSzVvNXB
               IZmd1cFBwbHRqMXFoQUp3IiwgImFnZV9lcXVhbF9vcl9vdmVyIiwgeyJfc2QiOiBbIjF
               0RWl5elBSWU9Lc2Y3U3NZR01nUFpLc09UMWxRWlJ4SFhBMHI1X0J3a2siLCAiQ1ZLbmx
               5NVA5MHlKczNFd3R4UWlPdFVjemFYQ1lOQTRJY3pSYW9ock1EZyIsICJhNDQtZzJHcjh
               fM0FtSncyWFo4a0kxeTBRel96ZTlpT2NXMlczUkxwWEdnIiwgImdrdnkwRnV2QkJ2ajB
               oczJaTnd4Y3FPbGY4bXUyLWtDRTctTmIyUXh1QlUiLCAiaHJZNEhubUY1YjVKd0M5ZVR
               6YUZDVWNlSVFBYUlkaHJxVVhRTkNXYmZaSSIsICJ5NlNGclZGUnlxNTBJYlJKdmlUWnF
               xalFXejB0TGl1Q21NZU8wS3FhekdJIl19XQ~WyJqN0FEZGIwVVZiMExpMGNpUGNQMGV3
               IiwgImFnZV9pbl95ZWFycyIsIDYyXQ~WyJXcHhKckZ1WDh1U2kycDRodDA5anZ3IiwgI
               mFnZV9iaXJ0aF95ZWFyIiwgMTk2M10~WyJhdFNtRkFDWU1iSlZLRDA1bzNKZ3RRIiwgI
               mlzc3VhbmNlX2RhdGUiLCAiMjAyMC0wMy0xMSJd~WyI0S3lSMzJvSVp0LXprV3ZGcWJV
               TEtnIiwgImV4cGlyeV9kYXRlIiwgIjIwMzAtMDMtMTIiXQ~WyJjaEJDc3loeWgtSjg2S
               S1hd1FEaUNRIiwgImlzc3VpbmdfYXV0aG9yaXR5IiwgIkRFIl0~WyJmbE5QMW5jTXo5T
               GctYzlxTUl6XzlnIiwgImlzc3VpbmdfY291bnRyeSIsICJERSJd~
            """.replace("\\s".toRegex(), "")

        val sdJwtRfcAppendixA3SdJwtKbCompactSerialization =
            """
               eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImRjK3NkLWp3dCJ9.eyJfc2QiOiBbIjBIWm1
               uU0lQejMzN2tTV2U3QzM0bC0tODhnekppLWVCSjJWel9ISndBVGciLCAiMUNybjAzV21
               VZVJXcDR6d1B2dkNLWGw5WmFRcC1jZFFWX2dIZGFHU1dvdyIsICIycjAwOWR6dkh1VnJ
               XclJYVDVrSk1tSG5xRUhIbldlME1MVlp3OFBBVEI4IiwgIjZaTklTRHN0NjJ5bWxyT0F
               rYWRqZEQ1WnVsVDVBMjk5Sjc4U0xoTV9fT3MiLCAiNzhqZzc3LUdZQmVYOElRZm9FTFB
               5TDBEWVBkbWZabzBKZ1ZpVjBfbEtDTSIsICI5MENUOEFhQlBibjVYOG5SWGtlc2p1MWk
               wQnFoV3FaM3dxRDRqRi1xREdrIiwgIkkwMGZjRlVvRFhDdWNwNXl5MnVqcVBzc0RWR2F
               XTmlVbGlOel9hd0QwZ2MiLCAiS2pBWGdBQTlONVdIRUR0UkloNHU1TW4xWnNXaXhoaFd
               BaVgtQTRRaXdnQSIsICJMYWk2SVU2ZDdHUWFnWFI3QXZHVHJuWGdTbGQzejhFSWdfZnY
               zZk9aMVdnIiwgIkxlemphYlJxaVpPWHpFWW1WWmY4Uk1pOXhBa2QzX00xTFo4VTdFNHM
               zdTQiLCAiUlR6M3FUbUZOSGJwV3JyT01aUzQxRjQ3NGtGcVJ2M3ZJUHF0aDZQVWhsTSI
               sICJXMTRYSGJVZmZ6dVc0SUZNanBTVGIxbWVsV3hVV2Y0Tl9vMmxka2tJcWM4IiwgIld
               UcEk3UmNNM2d4WnJ1UnBYemV6U2JrYk9yOTNQVkZ2V3g4d29KM2oxY0UiLCAiX29oSlZ
               JUUlCc1U0dXBkTlM0X3c0S2IxTUhxSjBMOXFMR3NoV3E2SlhRcyIsICJ5NTBjemMwSVN
               DaHlfYnNiYTFkTW9VdUFPUTVBTW1PU2ZHb0VlODF2MUZVIl0sICJpc3MiOiAiaHR0cHM
               6Ly9waWQtaXNzdWVyLmJ1bmQuZGUuZXhhbXBsZSIsICJpYXQiOiAxNjgzMDAwMDAwLCA
               iZXhwIjogMTg4MzAwMDAwMCwgInZjdCI6ICJ1cm46ZXVkaTpwaWQ6ZGU6MSIsICJfc2R
               fYWxnIjogInNoYS0yNTYiLCAiY25mIjogeyJqd2siOiB7Imt0eSI6ICJFQyIsICJjcnY
               iOiAiUC0yNTYiLCAieCI6ICJUQ0FFUjE5WnZ1M09IRjRqNFc0dmZTVm9ISVAxSUxpbER
               sczd2Q2VHZW1jIiwgInkiOiAiWnhqaVdXYlpNUUdIVldLVlE0aGJTSWlyc1ZmdWVjQ0U
               2dDRqVDlGMkhaUSJ9fX0.jZdt97QHNbJlmVF-2B1ZDc0HbkZW8QkO2aId2dL3LaZMSlF
               3axe8V8lXH4eC3F8WI0-_Zb7SpPTnhaXQoP9AVQ~WyJlSzVvNXBIZmd1cFBwbHRqMXFo
               QUp3IiwgImFnZV9lcXVhbF9vcl9vdmVyIiwgeyJfc2QiOiBbIjF0RWl5elBSWU9Lc2Y3
               U3NZR01nUFpLc09UMWxRWlJ4SFhBMHI1X0J3a2siLCAiQ1ZLbmx5NVA5MHlKczNFd3R4
               UWlPdFVjemFYQ1lOQTRJY3pSYW9ock1EZyIsICJhNDQtZzJHcjhfM0FtSncyWFo4a0kx
               eTBRel96ZTlpT2NXMlczUkxwWEdnIiwgImdrdnkwRnV2QkJ2ajBoczJaTnd4Y3FPbGY4
               bXUyLWtDRTctTmIyUXh1QlUiLCAiaHJZNEhubUY1YjVKd0M5ZVR6YUZDVWNlSVFBYUlk
               aHJxVVhRTkNXYmZaSSIsICJ5NlNGclZGUnlxNTBJYlJKdmlUWnFxalFXejB0TGl1Q21N
               ZU8wS3FhekdJIl19XQ~WyJPQktsVFZsdkxnLUFkd3FZR2JQOFpBIiwgIjE4IiwgdHJ1Z
               V0~WyJsa2x4RjVqTVlsR1RQVW92TU5JdkNBIiwgIm5hdGlvbmFsaXRpZXMiLCBbIkRFI
               l1d~eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImtiK2p3dCJ9.eyJub25jZSI6ICIxMjM
               0NTY3ODkwIiwgImF1ZCI6ICJodHRwczovL3ZlcmlmaWVyLmV4YW1wbGUub3JnIiwgIml
               hdCI6IDE3NDg0NTQyNzEsICJzZF9oYXNoIjogIk9YNUM3ejVPcXV0MmZhTGVkc3NrRTl
               1TTZoTC1FN3JVaWJfOVl4LWFzRk0ifQ.i7B5FOvjBpJd1aaBJ1T_AkhJP_MwMaL6HHXm
               NziJ1j7RgOCRfIBhswg-tSuVs03bmcMGiAXXiJA32LzTFfh6cA
            """.replace("\\s".toRegex(), "")

        val sdJwtRfcAppendixA4SdJwtCompactSerialization =
            """
               eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImV4YW1wbGUrc2Qtand0In0.eyJAY29udGV4
               dCI6IFsiaHR0cHM6Ly93d3cudzMub3JnLzIwMTgvY3JlZGVudGlhbHMvdjEiLCAiaHR0
               cHM6Ly93M2lkLm9yZy92YWNjaW5hdGlvbi92MSJdLCAidHlwZSI6IFsiVmVyaWZpYWJs
               ZUNyZWRlbnRpYWwiLCAiVmFjY2luYXRpb25DZXJ0aWZpY2F0ZSJdLCAiaXNzdWVyIjog
               Imh0dHBzOi8vZXhhbXBsZS5jb20vaXNzdWVyIiwgImlzc3VhbmNlRGF0ZSI6ICIyMDIz
               LTAyLTA5VDExOjAxOjU5WiIsICJleHBpcmF0aW9uRGF0ZSI6ICIyMDI4LTAyLTA4VDEx
               OjAxOjU5WiIsICJuYW1lIjogIkNPVklELTE5IFZhY2NpbmF0aW9uIENlcnRpZmljYXRl
               IiwgImRlc2NyaXB0aW9uIjogIkNPVklELTE5IFZhY2NpbmF0aW9uIENlcnRpZmljYXRl
               IiwgImNyZWRlbnRpYWxTdWJqZWN0IjogeyJfc2QiOiBbIjFWX0stOGxEUThpRlhCRlhi
               Wlk5ZWhxUjRIYWJXQ2k1VDB5Ykl6WlBld3ciLCAiSnpqTGd0UDI5ZFAtQjN0ZDEyUDY3
               NGdGbUsyenk4MUhNdEJnZjZDSk5XZyIsICJSMmZHYmZBMDdaX1lsa3FtTlp5bWExeHl5
               eDFYc3RJaVM2QjFZYmwySlo0IiwgIlRDbXpybDdLMmdldl9kdTdwY01JeXpSTEhwLVll
               Zy1GbF9jeHRyVXZQeGciLCAiVjdrSkJMSzc4VG1WRE9tcmZKN1p1VVBIdUtfMmNjN3la
               UmE0cVYxdHh3TSIsICJiMGVVc3ZHUC1PRERkRm9ZNE5semxYYzN0RHNsV0p0Q0pGNzVO
               dzhPal9nIiwgInpKS19lU01YandNOGRYbU1aTG5JOEZHTTA4ekozX3ViR2VFTUotNVRC
               eTAiXSwgInZhY2NpbmUiOiB7Il9zZCI6IFsiMWNGNWhMd2toTU5JYXFmV0pyWEk3Tk1X
               ZWRMLTlmNlkyUEE1MnlQalNaSSIsICJIaXk2V1d1ZUxENWJuMTYyOTh0UHY3R1hobWxk
               TURPVG5CaS1DWmJwaE5vIiwgIkxiMDI3cTY5MWpYWGwtakM3M3ZpOGViT2o5c214M0Mt
               X29nN2dBNFRCUUUiXSwgInR5cGUiOiAiVmFjY2luZSJ9LCAicmVjaXBpZW50IjogeyJf
               c2QiOiBbIjFsU1FCTlkyNHEwVGg2T0d6dGhxLTctNGw2Y0FheHJZWE9HWnBlV19sbkEi
               LCAiM256THE4MU0yb04wNndkdjFzaEh2T0VKVnhaNUtMbWREa0hFREpBQldFSSIsICJQ
               bjFzV2kwNkc0TEpybm4tX1JUMFJiTV9IVGR4blBKUXVYMmZ6V3ZfSk9VIiwgImxGOXV6
               ZHN3N0hwbEdMYzcxNFRyNFdPN01HSnphN3R0N1FGbGVDWDRJdHciXSwgInR5cGUiOiAi
               VmFjY2luZVJlY2lwaWVudCJ9LCAidHlwZSI6ICJWYWNjaW5hdGlvbkV2ZW50In0sICJf
               c2RfYWxnIjogInNoYS0yNTYiLCAiY25mIjogeyJqd2siOiB7Imt0eSI6ICJFQyIsICJj
               cnYiOiAiUC0yNTYiLCAieCI6ICJUQ0FFUjE5WnZ1M09IRjRqNFc0dmZTVm9ISVAxSUxp
               bERsczd2Q2VHZW1jIiwgInkiOiAiWnhqaVdXYlpNUUdIVldLVlE0aGJTSWlyc1ZmdWVj
               Q0U2dDRqVDlGMkhaUSJ9fX0.umiUzP5osIlBr2oY_qEEVRXDHTPgEsdc8vAgnSQUfgrY
               2WBvvnAdftbHGs496ZW8bsK096myVYIQJyplHinDEA~WyIyR0xDNDJzS1F2ZUNmR2Zye
               U5STjl3IiwgImF0Y0NvZGUiLCAiSjA3QlgwMyJd~WyJlbHVWNU9nM2dTTklJOEVZbnN4
               QV9BIiwgIm1lZGljaW5hbFByb2R1Y3ROYW1lIiwgIkNPVklELTE5IFZhY2NpbmUgTW9k
               ZXJuYSJd~WyI2SWo3dE0tYTVpVlBHYm9TNXRtdlZBIiwgIm1hcmtldGluZ0F1dGhvcml
               6YXRpb25Ib2xkZXIiLCAiTW9kZXJuYSBCaW90ZWNoIl0~WyJlSThaV205UW5LUHBOUGV
               OZW5IZGhRIiwgIm5leHRWYWNjaW5hdGlvbkRhdGUiLCAiMjAyMS0wOC0xNlQxMzo0MDo
               xMloiXQ~WyJRZ19PNjR6cUF4ZTQxMmExMDhpcm9BIiwgImNvdW50cnlPZlZhY2NpbmF0
               aW9uIiwgIkdFIl0~WyJBSngtMDk1VlBycFR0TjRRTU9xUk9BIiwgImRhdGVPZlZhY2Np
               bmF0aW9uIiwgIjIwMjEtMDYtMjNUMTM6NDA6MTJaIl0~WyJQYzMzSk0yTGNoY1VfbEhn
               Z3ZfdWZRIiwgIm9yZGVyIiwgIjMvMyJd~WyJHMDJOU3JRZmpGWFE3SW8wOXN5YWpBIiw
               gImdlbmRlciIsICJGZW1hbGUiXQ~WyJsa2x4RjVqTVlsR1RQVW92TU5JdkNBIiwgImJp
               cnRoRGF0ZSIsICIxOTYxLTA4LTE3Il0~WyJuUHVvUW5rUkZxM0JJZUFtN0FuWEZBIiwg
               ImdpdmVuTmFtZSIsICJNYXJpb24iXQ~WyI1YlBzMUlxdVpOYTBoa2FGenp6Wk53IiwgI
               mZhbWlseU5hbWUiLCAiTXVzdGVybWFubiJd~WyI1YTJXMF9OcmxFWnpmcW1rXzdQcS13
               IiwgImFkbWluaXN0ZXJpbmdDZW50cmUiLCAiUHJheGlzIFNvbW1lcmdhcnRlbiJd~WyJ
               5MXNWVTV3ZGZKYWhWZGd3UGdTN1JRIiwgImJhdGNoTnVtYmVyIiwgIjE2MjYzODI3MzY
               iXQ~WyJIYlE0WDhzclZXM1FEeG5JSmRxeU9BIiwgImhlYWx0aFByb2Zlc3Npb25hbCIs
               ICI4ODMxMTAwMDAwMTUzNzYiXQ~
            """.replace("\\s".toRegex(), "")

        val sdJwtRfcAppendixA4SdJwtKbCompactSerialization =
            """
               eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImV4YW1wbGUrc2Qtand0In0.eyJAY29udGV4
               dCI6IFsiaHR0cHM6Ly93d3cudzMub3JnLzIwMTgvY3JlZGVudGlhbHMvdjEiLCAiaHR0
               cHM6Ly93M2lkLm9yZy92YWNjaW5hdGlvbi92MSJdLCAidHlwZSI6IFsiVmVyaWZpYWJs
               ZUNyZWRlbnRpYWwiLCAiVmFjY2luYXRpb25DZXJ0aWZpY2F0ZSJdLCAiaXNzdWVyIjog
               Imh0dHBzOi8vZXhhbXBsZS5jb20vaXNzdWVyIiwgImlzc3VhbmNlRGF0ZSI6ICIyMDIz
               LTAyLTA5VDExOjAxOjU5WiIsICJleHBpcmF0aW9uRGF0ZSI6ICIyMDI4LTAyLTA4VDEx
               OjAxOjU5WiIsICJuYW1lIjogIkNPVklELTE5IFZhY2NpbmF0aW9uIENlcnRpZmljYXRl
               IiwgImRlc2NyaXB0aW9uIjogIkNPVklELTE5IFZhY2NpbmF0aW9uIENlcnRpZmljYXRl
               IiwgImNyZWRlbnRpYWxTdWJqZWN0IjogeyJfc2QiOiBbIjFWX0stOGxEUThpRlhCRlhi
               Wlk5ZWhxUjRIYWJXQ2k1VDB5Ykl6WlBld3ciLCAiSnpqTGd0UDI5ZFAtQjN0ZDEyUDY3
               NGdGbUsyenk4MUhNdEJnZjZDSk5XZyIsICJSMmZHYmZBMDdaX1lsa3FtTlp5bWExeHl5
               eDFYc3RJaVM2QjFZYmwySlo0IiwgIlRDbXpybDdLMmdldl9kdTdwY01JeXpSTEhwLVll
               Zy1GbF9jeHRyVXZQeGciLCAiVjdrSkJMSzc4VG1WRE9tcmZKN1p1VVBIdUtfMmNjN3la
               UmE0cVYxdHh3TSIsICJiMGVVc3ZHUC1PRERkRm9ZNE5semxYYzN0RHNsV0p0Q0pGNzVO
               dzhPal9nIiwgInpKS19lU01YandNOGRYbU1aTG5JOEZHTTA4ekozX3ViR2VFTUotNVRC
               eTAiXSwgInZhY2NpbmUiOiB7Il9zZCI6IFsiMWNGNWhMd2toTU5JYXFmV0pyWEk3Tk1X
               ZWRMLTlmNlkyUEE1MnlQalNaSSIsICJIaXk2V1d1ZUxENWJuMTYyOTh0UHY3R1hobWxk
               TURPVG5CaS1DWmJwaE5vIiwgIkxiMDI3cTY5MWpYWGwtakM3M3ZpOGViT2o5c214M0Mt
               X29nN2dBNFRCUUUiXSwgInR5cGUiOiAiVmFjY2luZSJ9LCAicmVjaXBpZW50IjogeyJf
               c2QiOiBbIjFsU1FCTlkyNHEwVGg2T0d6dGhxLTctNGw2Y0FheHJZWE9HWnBlV19sbkEi
               LCAiM256THE4MU0yb04wNndkdjFzaEh2T0VKVnhaNUtMbWREa0hFREpBQldFSSIsICJQ
               bjFzV2kwNkc0TEpybm4tX1JUMFJiTV9IVGR4blBKUXVYMmZ6V3ZfSk9VIiwgImxGOXV6
               ZHN3N0hwbEdMYzcxNFRyNFdPN01HSnphN3R0N1FGbGVDWDRJdHciXSwgInR5cGUiOiAi
               VmFjY2luZVJlY2lwaWVudCJ9LCAidHlwZSI6ICJWYWNjaW5hdGlvbkV2ZW50In0sICJf
               c2RfYWxnIjogInNoYS0yNTYiLCAiY25mIjogeyJqd2siOiB7Imt0eSI6ICJFQyIsICJj
               cnYiOiAiUC0yNTYiLCAieCI6ICJUQ0FFUjE5WnZ1M09IRjRqNFc0dmZTVm9ISVAxSUxp
               bERsczd2Q2VHZW1jIiwgInkiOiAiWnhqaVdXYlpNUUdIVldLVlE0aGJTSWlyc1ZmdWVj
               Q0U2dDRqVDlGMkhaUSJ9fX0.umiUzP5osIlBr2oY_qEEVRXDHTPgEsdc8vAgnSQUfgrY
               2WBvvnAdftbHGs496ZW8bsK096myVYIQJyplHinDEA~WyJQYzMzSk0yTGNoY1VfbEhnZ
               3ZfdWZRIiwgIm9yZGVyIiwgIjMvMyJd~WyJBSngtMDk1VlBycFR0TjRRTU9xUk9BIiwg
               ImRhdGVPZlZhY2NpbmF0aW9uIiwgIjIwMjEtMDYtMjNUMTM6NDA6MTJaIl0~WyIyR0xD
               NDJzS1F2ZUNmR2ZyeU5STjl3IiwgImF0Y0NvZGUiLCAiSjA3QlgwMyJd~WyJlbHVWNU9
               nM2dTTklJOEVZbnN4QV9BIiwgIm1lZGljaW5hbFByb2R1Y3ROYW1lIiwgIkNPVklELTE
               5IFZhY2NpbmUgTW9kZXJuYSJd~eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImtiK2p3dC
               J9.eyJub25jZSI6ICIxMjM0NTY3ODkwIiwgImF1ZCI6ICJodHRwczovL3ZlcmlmaWVyL
               mV4YW1wbGUub3JnIiwgImlhdCI6IDE3NDg0NTQyNzEsICJzZF9oYXNoIjogIkdXNDk4U
               1hJWGxWTjh4SGRYM01kUWZaQ29LTTN3S2lxOTBSLWFYX2RKNGcifQ.6Il5IDkqqpYr-b
               InghcdoFKFghm1xNYCGWR9OdiwovqHVM3KQCuVQzvuQjycriTg8IKE8Ue54L-uKuYxPl
               yRAg
            """.replace("\\s".toRegex(), "")

    }

    @Test
    fun testVerifysdJwtRfcSection51() = runTest {
        val sdJwt = SdJwt.fromCompactSerialization(sdJwtRfcSection51SdJwtCompactSerialization)

        assertEquals(
            """
                [
                  [
                    "2GLC42sKQveCfGfryNRN9w",
                    "given_name",
                    "John"
                  ],
                  [
                    "eluV5Og3gSNII8EYnsxA_A",
                    "family_name",
                    "Doe"
                  ],
                  [
                    "6Ij7tM-a5iVPGboS5tmvVA",
                    "email",
                    "johndoe@example.com"
                  ],
                  [
                    "eI8ZWm9QnKPpNPeNenHdhQ",
                    "phone_number",
                    "+1-202-555-0101"
                  ],
                  [
                    "Qg_O64zqAxe412a108iroA",
                    "phone_number_verified",
                    true
                  ],
                  [
                    "AJx-095VPrpTtN4QMOqROA",
                    "address",
                    {
                      "street_address": "123 Main St",
                      "locality": "Anytown",
                      "region": "Anystate",
                      "country": "US"
                    }
                  ],
                  [
                    "Pc33JM2LchcU_lHggv_ufQ",
                    "birthdate",
                    "1940-01-01"
                  ],
                  [
                    "G02NSrQfjFXQ7Io09syajA",
                    "updated_at",
                    1570000000
                  ],
                  [
                    "lklxF5jMYlGTPUovMNIvCA",
                    "US"
                  ],
                  [
                    "nPuoQnkRFq3BIeAm7AnXFA",
                    "DE"
                  ]
                ]
            """.trimIndent().trim(),
            prettyPrintDisclosures(sdJwt.disclosures)
        )

        assertEquals(
            """
                {
                  "iss": "https://issuer.example.com",
                  "iat": 1683000000,
                  "exp": 1883000000,
                  "sub": "user_42",
                  "nationalities": [
                    "US",
                    "DE"
                  ],
                  "cnf": {
                    "jwk": {
                      "kty": "EC",
                      "crv": "P-256",
                      "x": "TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc",
                      "y": "ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"
                    }
                  },
                  "updated_at": 1570000000,
                  "email": "johndoe@example.com",
                  "phone_number": "+1-202-555-0101",
                  "family_name": "Doe",
                  "phone_number_verified": true,
                  "address": {
                    "street_address": "123 Main St",
                    "locality": "Anytown",
                    "region": "Anystate",
                    "country": "US"
                  },
                  "birthdate": "1940-01-01",
                  "given_name": "John"
                }
            """.trimIndent().trim(),
            prettyJson.encodeToString(sdJwt.verify(sdJwtRfcIssuerKey))
        )
    }

    @Test
    fun testVerifySdJwtRfcAppendixA1() = runTest {
        val sdJwt = SdJwt.fromCompactSerialization(sdJwtRfcAppendixA1SdJwtCompactSerialization)
        assertEquals(
            """
                {
                  "_sd": [
                    "C9inp6YoRaEXR427zYJP7Qrk1WH_8bdwOA_YUrUnGQU",
                    "Kuet1yAa0HIQvYnOVd59hcViO9Ug6J2kSfqYRBeowvE",
                    "MMldOFFzB2d0umlmpTIaGerhWdU_PpYfLvKhh_f_9aY",
                    "X6ZAYOII2vPN40V7xExZwVwz7yRmLNcVwt5DL8RLv4g",
                    "Y34zmIo0QLLOtdMpXGwjBgLvr17yEhhYT0FGofR-aIE",
                    "fyGp0WTwwPv2JDQln1lSiaeobZsMWA10bQ5989-9DTs",
                    "ommFAicVT8LGHCB0uywx7fYuo3MHYKO15cz-RZEYM5Q",
                    "s0BKYsLWxQQeU8tVlltM7MKsIRTrEIa1PkJmqxBBf5U"
                  ],
                  "iss": "https://issuer.example.com",
                  "iat": 1683000000,
                  "exp": 1883000000,
                  "address": {
                    "_sd": [
                      "6aUhzYhZ7SJ1kVmagQAO3u2ETN2CC1aHheZpKnaF0_E",
                      "AzLlFobkJ2xiaupREPyoJz-9-NSldB6Cgjr7fUyoHzg",
                      "PzzcVu0qbMuBGSjulfewzkesD9zutOExn5EWNwkrQ-k",
                      "b2Dkw0jcIF9rGg8_PF8ZcvncW7zwZj5ryBWvXfrpzek",
                      "cPYJHIZ8Vu-f9CCyVub2UfgEk8jvvXezwK1p_JneeXQ",
                      "glT3hrSU7fSWgwF5UDZmWwBTw32gnUldIhi8hGVCaV4",
                      "rvJd6iq6T5ejmsBMoGwuNXh9qAAFATAci40oidEeVsA",
                      "uNHoWYhXsZhVJCNE2Dqy-zqt7t69gJKy5QaFv7GrMX4"
                    ]
                  },
                  "_sd_alg": "sha-256"
                }
            """.trimIndent().trim(),
            prettyJson.encodeToString(sdJwt.jwtBody)
        )
        assertEquals(
            """
                {
                  "iss": "https://issuer.example.com",
                  "iat": 1683000000,
                  "exp": 1883000000,
                  "address": {
                    "region": "港区",
                    "country": "JP"
                  }
                }
            """.trimIndent().trim(),
            prettyJson.encodeToString(sdJwt.verify(sdJwtRfcIssuerKey))
        )
    }

    @Test
    fun testVerifySdJwtRfcAppendixA2() = runTest {
        val sdJwt = SdJwt.fromCompactSerialization(sdJwtRfcAppendixA2SdJwtCompactSerialization)
        assertEquals(
            """
                {
                  "_sd": [
                    "-aSznId9mWM8ocuQolCllsxVggq1-vHW4OtnhUtVmWw",
                    "IKbrYNn3vA7WEFrysvbdBJjDDU_EvQIr0W18vTRpUSg",
                    "otkxuT14nBiwzNJ3MPaOitOl9pVnXOaEHal_xkyNfKI"
                  ],
                  "iss": "https://issuer.example.com",
                  "iat": 1683000000,
                  "exp": 1883000000,
                  "verified_claims": {
                    "verification": {
                      "_sd": [
                        "7h4UE9qScvDKodXVCuoKfKBJpVBfXMF_TmAGVaZe3Sc",
                        "vTwe3raHIFYgFA3xaUD2aMxFz5oDo8iBu05qKlOg9Lw"
                      ],
                      "trust_framework": "de_aml",
                      "evidence": [
                        {
                          "...": "tYJ0TDucyZZCRMbROG4qRO5vkPSFRxFhUELc18CSl3k"
                        }
                      ]
                    },
                    "claims": {
                      "_sd": [
                        "RiOiCn6_w5ZHaadkQMrcQJf0Jte5RwurRs54231DTlo",
                        "S_498bbpKzB6Eanftss0xc7cOaoneRr3pKr7NdRmsMo",
                        "WNA-UNK7F_zhsAb9syWO6IIQ1uHlTmOU8r8CvJ0cIMk",
                        "Wxh_sV3iRH9bgrTBJi-aYHNCLt-vjhX1sd-igOf_9lk",
                        "_O-wJiH3enSB4ROHntToQT8JmLtz-mhO2f1c89XoerQ",
                        "hvDXhwmGcJQsBCA2OtjuLAcwAMpDsaU0nkovcKOqWNE"
                      ]
                    }
                  },
                  "_sd_alg": "sha-256"
                }
            """.trimIndent().trim(),
            prettyJson.encodeToString(sdJwt.jwtBody)
        )

        assertEquals(
            """
                [
                  [
                    "2GLC42sKQveCfGfryNRN9w",
                    "time",
                    "2012-04-23T18:25Z"
                  ],
                  [
                    "Pc33JM2LchcU_lHggv_ufQ",
                    {
                      "_sd": [
                        "9wpjVPWuD7PK0nsQDL8B06lmdgV3LVybhHydQpTNyLI",
                        "G5EnhOAOoU9X_6QMNvzFXjpEA_Rc-AEtm1bG_wcaKIk",
                        "IhwFrWUB63RcZq9yvgZ0XPc7Gowh3O2kqXeBIswg1B4",
                        "WpxQ4HSoEtcTmCCKOeDslB_emucYLz2oO8oHNr1bEVQ"
                      ]
                    }
                  ],
                  [
                    "eI8ZWm9QnKPpNPeNenHdhQ",
                    "method",
                    "pipp"
                  ],
                  [
                    "G02NSrQfjFXQ7Io09syajA",
                    "given_name",
                    "Max"
                  ],
                  [
                    "lklxF5jMYlGTPUovMNIvCA",
                    "family_name",
                    "Müller"
                  ],
                  [
                    "y1sVU5wdfJahVdgwPgS7RQ",
                    "address",
                    {
                      "locality": "Maxstadt",
                      "postal_code": "12344",
                      "country": "DE",
                      "street_address": "Weidenstraße 22"
                    }
                  ]
                ]
            """.trimIndent().trim(),
            prettyPrintDisclosures(sdJwt.disclosures)
        )

        assertEquals(
            """
               {
                 "iss": "https://issuer.example.com",
                 "iat": 1683000000,
                 "exp": 1883000000,
                 "verified_claims": {
                   "verification": {
                     "trust_framework": "de_aml",
                     "evidence": [
                       {
                         "method": "pipp"
                       }
                     ],
                     "time": "2012-04-23T18:25Z"
                   },
                   "claims": {
                     "given_name": "Max",
                     "family_name": "Müller",
                     "address": {
                       "locality": "Maxstadt",
                       "postal_code": "12344",
                       "country": "DE",
                       "street_address": "Weidenstraße 22"
                     }
                   }
                 }
               }
            """.trimIndent().trim(),
            prettyJson.encodeToString(sdJwt.verify(sdJwtRfcIssuerKey))
        )
    }

    @Test
    fun testVerifySdJwtRfcAppendixA3() = runTest {
        val sdJwt = SdJwt.fromCompactSerialization(sdJwtRfcAppendixA3SdJwtCompactSerialization)
        assertEquals(
            """
                {
                  "_sd": [
                    "0HZmnSIPz337kSWe7C34l--88gzJi-eBJ2Vz_HJwATg",
                    "1Crn03WmUeRWp4zwPvvCKXl9ZaQp-cdQV_gHdaGSWow",
                    "2r009dzvHuVrWrRXT5kJMmHnqEHHnWe0MLVZw8PATB8",
                    "6ZNISDst62ymlrOAkadjdD5ZulT5A299J78SLhM__Os",
                    "78jg77-GYBeX8IQfoELPyL0DYPdmfZo0JgViV0_lKCM",
                    "90CT8AaBPbn5X8nRXkesju1i0BqhWqZ3wqD4jF-qDGk",
                    "I00fcFUoDXCucp5yy2ujqPssDVGaWNiUliNz_awD0gc",
                    "KjAXgAA9N5WHEDtRIh4u5Mn1ZsWixhhWAiX-A4QiwgA",
                    "Lai6IU6d7GQagXR7AvGTrnXgSld3z8EIg_fv3fOZ1Wg",
                    "LezjabRqiZOXzEYmVZf8RMi9xAkd3_M1LZ8U7E4s3u4",
                    "RTz3qTmFNHbpWrrOMZS41F474kFqRv3vIPqth6PUhlM",
                    "W14XHbUffzuW4IFMjpSTb1melWxUWf4N_o2ldkkIqc8",
                    "WTpI7RcM3gxZruRpXzezSbkbOr93PVFvWx8woJ3j1cE",
                    "_ohJVIQIBsU4updNS4_w4Kb1MHqJ0L9qLGshWq6JXQs",
                    "y50czc0ISChy_bsba1dMoUuAOQ5AMmOSfGoEe81v1FU"
                  ],
                  "iss": "https://pid-issuer.bund.de.example",
                  "iat": 1683000000,
                  "exp": 1883000000,
                  "vct": "urn:eudi:pid:de:1",
                  "_sd_alg": "sha-256",
                  "cnf": {
                    "jwk": {
                      "kty": "EC",
                      "crv": "P-256",
                      "x": "TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc",
                      "y": "ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"
                    }
                  }
                }
            """.trimIndent().trim(),
            prettyJson.encodeToString(sdJwt.jwtBody)
        )

        assertEquals(
            """
                [
                  [
                    "2GLC42sKQveCfGfryNRN9w",
                    "given_name",
                    "Erika"
                  ],
                  [
                    "eluV5Og3gSNII8EYnsxA_A",
                    "family_name",
                    "Mustermann"
                  ],
                  [
                    "6Ij7tM-a5iVPGboS5tmvVA",
                    "birthdate",
                    "1963-08-12"
                  ],
                  [
                    "eI8ZWm9QnKPpNPeNenHdhQ",
                    "street_address",
                    "Heidestraße 17"
                  ],
                  [
                    "Qg_O64zqAxe412a108iroA",
                    "locality",
                    "Köln"
                  ],
                  [
                    "AJx-095VPrpTtN4QMOqROA",
                    "postal_code",
                    "51147"
                  ],
                  [
                    "Pc33JM2LchcU_lHggv_ufQ",
                    "country",
                    "DE"
                  ],
                  [
                    "G02NSrQfjFXQ7Io09syajA",
                    "address",
                    {
                      "_sd": [
                        "ALZERsSn5WNiEXdCksW8I5qQw3_NpAnRqpSAZDudgw8",
                        "D__W_uYcvRz3tvUnIJvBDHiTc7C__qHd0xNKwIs_w9k",
                        "eBpCXU1J5dhH2g4t8QYNW5ExS9AxUVblUodoLYoPho0",
                        "xOPy9-gJALK6UbWKFLR85cOByUD3AbNwFg3I3YfQE_I"
                      ]
                    }
                  ],
                  [
                    "lklxF5jMYlGTPUovMNIvCA",
                    "nationalities",
                    [
                      "DE"
                    ]
                  ],
                  [
                    "nPuoQnkRFq3BIeAm7AnXFA",
                    "sex",
                    2
                  ],
                  [
                    "5bPs1IquZNa0hkaFzzzZNw",
                    "birth_family_name",
                    "Gabler"
                  ],
                  [
                    "5a2W0_NrlEZzfqmk_7Pq-w",
                    "locality",
                    "Berlin"
                  ],
                  [
                    "y1sVU5wdfJahVdgwPgS7RQ",
                    "country",
                    "DE"
                  ],
                  [
                    "HbQ4X8srVW3QDxnIJdqyOA",
                    "place_of_birth",
                    {
                      "_sd": [
                        "KUViaaLnY5jSML90G29OOLENPbbXfhSjSPMjZaGkxAE",
                        "YbsT0S76VqXCVsd1jUSlwKPDgmALeB1uZclFHXf-USQ"
                      ]
                    }
                  ],
                  [
                    "C9GSoujviJquEgYfojCb1A",
                    "12",
                    true
                  ],
                  [
                    "kx5kF17V-x0JmwUx9vgvtw",
                    "14",
                    true
                  ],
                  [
                    "H3o1uswP760Fi2yeGdVCEQ",
                    "16",
                    true
                  ],
                  [
                    "OBKlTVlvLg-AdwqYGbP8ZA",
                    "18",
                    true
                  ],
                  [
                    "M0Jb57t41ubrkSuyrDT3xA",
                    "21",
                    true
                  ],
                  [
                    "DsmtKNgpV4dAHpjrcaosAw",
                    "65",
                    false
                  ],
                  [
                    "eK5o5pHfgupPpltj1qhAJw",
                    "age_equal_or_over",
                    {
                      "_sd": [
                        "1tEiyzPRYOKsf7SsYGMgPZKsOT1lQZRxHXA0r5_Bwkk",
                        "CVKnly5P90yJs3EwtxQiOtUczaXCYNA4IczRaohrMDg",
                        "a44-g2Gr8_3AmJw2XZ8kI1y0Qz_ze9iOcW2W3RLpXGg",
                        "gkvy0FuvBBvj0hs2ZNwxcqOlf8mu2-kCE7-Nb2QxuBU",
                        "hrY4HnmF5b5JwC9eTzaFCUceIQAaIdhrqUXQNCWbfZI",
                        "y6SFrVFRyq50IbRJviTZqqjQWz0tLiuCmMeO0KqazGI"
                      ]
                    }
                  ],
                  [
                    "j7ADdb0UVb0Li0ciPcP0ew",
                    "age_in_years",
                    62
                  ],
                  [
                    "WpxJrFuX8uSi2p4ht09jvw",
                    "age_birth_year",
                    1963
                  ],
                  [
                    "atSmFACYMbJVKD05o3JgtQ",
                    "issuance_date",
                    "2020-03-11"
                  ],
                  [
                    "4KyR32oIZt-zkWvFqbULKg",
                    "expiry_date",
                    "2030-03-12"
                  ],
                  [
                    "chBCsyhyh-J86I-awQDiCQ",
                    "issuing_authority",
                    "DE"
                  ],
                  [
                    "flNP1ncMz9Lg-c9qMIz_9g",
                    "issuing_country",
                    "DE"
                  ]
                ]
            """.trimIndent().trim(),
            prettyPrintDisclosures(sdJwt.disclosures)
        )

        assertEquals(
            """
                {
                  "iss": "https://pid-issuer.bund.de.example",
                  "iat": 1683000000,
                  "exp": 1883000000,
                  "vct": "urn:eudi:pid:de:1",
                  "cnf": {
                    "jwk": {
                      "kty": "EC",
                      "crv": "P-256",
                      "x": "TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc",
                      "y": "ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"
                    }
                  },
                  "given_name": "Erika",
                  "place_of_birth": {
                    "locality": "Berlin",
                    "country": "DE"
                  },
                  "age_equal_or_over": {
                    "21": true,
                    "18": true,
                    "65": false,
                    "12": true,
                    "16": true,
                    "14": true
                  },
                  "issuing_authority": "DE",
                  "expiry_date": "2030-03-12",
                  "sex": 2,
                  "family_name": "Mustermann",
                  "birth_family_name": "Gabler",
                  "birthdate": "1963-08-12",
                  "age_birth_year": 1963,
                  "address": {
                    "street_address": "Heidestraße 17",
                    "locality": "Köln",
                    "country": "DE",
                    "postal_code": "51147"
                  },
                  "issuance_date": "2020-03-11",
                  "age_in_years": 62,
                  "issuing_country": "DE",
                  "nationalities": [
                    "DE"
                  ]
                }
               """.trimIndent().trim(),
            prettyJson.encodeToString(sdJwt.verify(sdJwtRfcIssuerKey))
        )
    }

    @Test
    fun testVerifySdJwtRfcAppendixA3KeyBinding() = runTest {
        val sdJwtKb =
            SdJwtKb.fromCompactSerialization(sdJwtRfcAppendixA3SdJwtKbCompactSerialization)
        assertEquals(
            """
                {
                  "_sd": [
                    "0HZmnSIPz337kSWe7C34l--88gzJi-eBJ2Vz_HJwATg",
                    "1Crn03WmUeRWp4zwPvvCKXl9ZaQp-cdQV_gHdaGSWow",
                    "2r009dzvHuVrWrRXT5kJMmHnqEHHnWe0MLVZw8PATB8",
                    "6ZNISDst62ymlrOAkadjdD5ZulT5A299J78SLhM__Os",
                    "78jg77-GYBeX8IQfoELPyL0DYPdmfZo0JgViV0_lKCM",
                    "90CT8AaBPbn5X8nRXkesju1i0BqhWqZ3wqD4jF-qDGk",
                    "I00fcFUoDXCucp5yy2ujqPssDVGaWNiUliNz_awD0gc",
                    "KjAXgAA9N5WHEDtRIh4u5Mn1ZsWixhhWAiX-A4QiwgA",
                    "Lai6IU6d7GQagXR7AvGTrnXgSld3z8EIg_fv3fOZ1Wg",
                    "LezjabRqiZOXzEYmVZf8RMi9xAkd3_M1LZ8U7E4s3u4",
                    "RTz3qTmFNHbpWrrOMZS41F474kFqRv3vIPqth6PUhlM",
                    "W14XHbUffzuW4IFMjpSTb1melWxUWf4N_o2ldkkIqc8",
                    "WTpI7RcM3gxZruRpXzezSbkbOr93PVFvWx8woJ3j1cE",
                    "_ohJVIQIBsU4updNS4_w4Kb1MHqJ0L9qLGshWq6JXQs",
                    "y50czc0ISChy_bsba1dMoUuAOQ5AMmOSfGoEe81v1FU"
                  ],
                  "iss": "https://pid-issuer.bund.de.example",
                  "iat": 1683000000,
                  "exp": 1883000000,
                  "vct": "urn:eudi:pid:de:1",
                  "_sd_alg": "sha-256",
                  "cnf": {
                    "jwk": {
                      "kty": "EC",
                      "crv": "P-256",
                      "x": "TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc",
                      "y": "ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"
                    }
                  }
                }
            """.trimIndent().trim(),
            prettyJson.encodeToString(sdJwtKb.sdJwt.jwtBody)
        )

        assertEquals(
            """
                [
                  [
                    "eK5o5pHfgupPpltj1qhAJw",
                    "age_equal_or_over",
                    {
                      "_sd": [
                        "1tEiyzPRYOKsf7SsYGMgPZKsOT1lQZRxHXA0r5_Bwkk",
                        "CVKnly5P90yJs3EwtxQiOtUczaXCYNA4IczRaohrMDg",
                        "a44-g2Gr8_3AmJw2XZ8kI1y0Qz_ze9iOcW2W3RLpXGg",
                        "gkvy0FuvBBvj0hs2ZNwxcqOlf8mu2-kCE7-Nb2QxuBU",
                        "hrY4HnmF5b5JwC9eTzaFCUceIQAaIdhrqUXQNCWbfZI",
                        "y6SFrVFRyq50IbRJviTZqqjQWz0tLiuCmMeO0KqazGI"
                      ]
                    }
                  ],
                  [
                    "OBKlTVlvLg-AdwqYGbP8ZA",
                    "18",
                    true
                  ],
                  [
                    "lklxF5jMYlGTPUovMNIvCA",
                    "nationalities",
                    [
                      "DE"
                    ]
                  ]
                ]
            """.trimIndent().trim(),
            prettyPrintDisclosures(sdJwtKb.sdJwt.disclosures)
        )

        assertEquals(
            """
               {
                 "iss": "https://pid-issuer.bund.de.example",
                 "iat": 1683000000,
                 "exp": 1883000000,
                 "vct": "urn:eudi:pid:de:1",
                 "cnf": {
                   "jwk": {
                     "kty": "EC",
                     "crv": "P-256",
                     "x": "TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc",
                     "y": "ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"
                   }
                 },
                 "age_equal_or_over": {
                   "18": true
                 },
                 "nationalities": [
                   "DE"
                 ]
               }
                  """.trimIndent().trim(),
            prettyJson.encodeToString(
                sdJwtKb.verify(
                    issuerKey = sdJwtRfcIssuerKey,
                    checkNonce = { nonce -> nonce == "1234567890" },
                    checkAudience = { audience -> audience == "https://verifier.example.org" },
                    checkCreationTime = { creationTime -> creationTime.toEpochMilliseconds() == 1748454271000L }
                ))
        )

        // Negative tests to check that callbacks are properly evaluated
        assertFailsWith(IllegalStateException::class) {
            sdJwtKb.verify(
                issuerKey = sdJwtRfcIssuerKey,
                checkNonce = { false },
                checkAudience = { audience -> audience == "https://verifier.example.org" },
                checkCreationTime = { creationTime -> creationTime.toEpochMilliseconds() == 1748454271000L }
            )
        }.let { error -> assertEquals("Failed verification of nonce", error.message) }
        assertFailsWith(IllegalStateException::class) {
            sdJwtKb.verify(
                issuerKey = sdJwtRfcIssuerKey,
                checkNonce = { nonce -> nonce == "1234567890" },
                checkAudience = { false },
                checkCreationTime = { creationTime -> creationTime.toEpochMilliseconds() == 1748454271000L }
            )
        }.let { error -> assertEquals("Failed verification of audience", error.message) }
        assertFailsWith(IllegalStateException::class) {
            sdJwtKb.verify(
                issuerKey = sdJwtRfcIssuerKey,
                checkNonce = { nonce -> nonce == "1234567890" },
                checkAudience = { audience -> audience == "https://verifier.example.org" },
                checkCreationTime = { false }
            )
        }.let { error -> assertEquals("Failed verification of creationTime", error.message) }
    }

    @Test
    fun testVerifySdJwtRfcAppendixA4() = runTest {
        val sdJwt = SdJwt.fromCompactSerialization(sdJwtRfcAppendixA4SdJwtCompactSerialization)
        assertEquals(
            """
                {
                  "@context": [
                    "https://www.w3.org/2018/credentials/v1",
                    "https://w3id.org/vaccination/v1"
                  ],
                  "type": [
                    "VerifiableCredential",
                    "VaccinationCertificate"
                  ],
                  "issuer": "https://example.com/issuer",
                  "issuanceDate": "2023-02-09T11:01:59Z",
                  "expirationDate": "2028-02-08T11:01:59Z",
                  "name": "COVID-19 Vaccination Certificate",
                  "description": "COVID-19 Vaccination Certificate",
                  "credentialSubject": {
                    "_sd": [
                      "1V_K-8lDQ8iFXBFXbZY9ehqR4HabWCi5T0ybIzZPeww",
                      "JzjLgtP29dP-B3td12P674gFmK2zy81HMtBgf6CJNWg",
                      "R2fGbfA07Z_YlkqmNZyma1xyyx1XstIiS6B1Ybl2JZ4",
                      "TCmzrl7K2gev_du7pcMIyzRLHp-Yeg-Fl_cxtrUvPxg",
                      "V7kJBLK78TmVDOmrfJ7ZuUPHuK_2cc7yZRa4qV1txwM",
                      "b0eUsvGP-ODDdFoY4NlzlXc3tDslWJtCJF75Nw8Oj_g",
                      "zJK_eSMXjwM8dXmMZLnI8FGM08zJ3_ubGeEMJ-5TBy0"
                    ],
                    "vaccine": {
                      "_sd": [
                        "1cF5hLwkhMNIaqfWJrXI7NMWedL-9f6Y2PA52yPjSZI",
                        "Hiy6WWueLD5bn16298tPv7GXhmldMDOTnBi-CZbphNo",
                        "Lb027q691jXXl-jC73vi8ebOj9smx3C-_og7gA4TBQE"
                      ],
                      "type": "Vaccine"
                    },
                    "recipient": {
                      "_sd": [
                        "1lSQBNY24q0Th6OGzthq-7-4l6cAaxrYXOGZpeW_lnA",
                        "3nzLq81M2oN06wdv1shHvOEJVxZ5KLmdDkHEDJABWEI",
                        "Pn1sWi06G4LJrnn-_RT0RbM_HTdxnPJQuX2fzWv_JOU",
                        "lF9uzdsw7HplGLc714Tr4WO7MGJza7tt7QFleCX4Itw"
                      ],
                      "type": "VaccineRecipient"
                    },
                    "type": "VaccinationEvent"
                  },
                  "_sd_alg": "sha-256",
                  "cnf": {
                    "jwk": {
                      "kty": "EC",
                      "crv": "P-256",
                      "x": "TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc",
                      "y": "ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"
                    }
                  }
                }
            """.trimIndent().trim(),
            prettyJson.encodeToString(sdJwt.jwtBody)
        )

        assertEquals(
            """
                [
                  [
                    "2GLC42sKQveCfGfryNRN9w",
                    "atcCode",
                    "J07BX03"
                  ],
                  [
                    "eluV5Og3gSNII8EYnsxA_A",
                    "medicinalProductName",
                    "COVID-19 Vaccine Moderna"
                  ],
                  [
                    "6Ij7tM-a5iVPGboS5tmvVA",
                    "marketingAuthorizationHolder",
                    "Moderna Biotech"
                  ],
                  [
                    "eI8ZWm9QnKPpNPeNenHdhQ",
                    "nextVaccinationDate",
                    "2021-08-16T13:40:12Z"
                  ],
                  [
                    "Qg_O64zqAxe412a108iroA",
                    "countryOfVaccination",
                    "GE"
                  ],
                  [
                    "AJx-095VPrpTtN4QMOqROA",
                    "dateOfVaccination",
                    "2021-06-23T13:40:12Z"
                  ],
                  [
                    "Pc33JM2LchcU_lHggv_ufQ",
                    "order",
                    "3/3"
                  ],
                  [
                    "G02NSrQfjFXQ7Io09syajA",
                    "gender",
                    "Female"
                  ],
                  [
                    "lklxF5jMYlGTPUovMNIvCA",
                    "birthDate",
                    "1961-08-17"
                  ],
                  [
                    "nPuoQnkRFq3BIeAm7AnXFA",
                    "givenName",
                    "Marion"
                  ],
                  [
                    "5bPs1IquZNa0hkaFzzzZNw",
                    "familyName",
                    "Mustermann"
                  ],
                  [
                    "5a2W0_NrlEZzfqmk_7Pq-w",
                    "administeringCentre",
                    "Praxis Sommergarten"
                  ],
                  [
                    "y1sVU5wdfJahVdgwPgS7RQ",
                    "batchNumber",
                    "1626382736"
                  ],
                  [
                    "HbQ4X8srVW3QDxnIJdqyOA",
                    "healthProfessional",
                    "883110000015376"
                  ]
                ]
            """.trimIndent().trim(),
            prettyPrintDisclosures(sdJwt.disclosures)
        )

        assertEquals(
            """
                {
                  "@context": [
                    "https://www.w3.org/2018/credentials/v1",
                    "https://w3id.org/vaccination/v1"
                  ],
                  "type": [
                    "VerifiableCredential",
                    "VaccinationCertificate"
                  ],
                  "issuer": "https://example.com/issuer",
                  "issuanceDate": "2023-02-09T11:01:59Z",
                  "expirationDate": "2028-02-08T11:01:59Z",
                  "name": "COVID-19 Vaccination Certificate",
                  "description": "COVID-19 Vaccination Certificate",
                  "credentialSubject": {
                    "vaccine": {
                      "type": "Vaccine",
                      "atcCode": "J07BX03",
                      "medicinalProductName": "COVID-19 Vaccine Moderna",
                      "marketingAuthorizationHolder": "Moderna Biotech"
                    },
                    "recipient": {
                      "type": "VaccineRecipient",
                      "familyName": "Mustermann",
                      "gender": "Female",
                      "birthDate": "1961-08-17",
                      "givenName": "Marion"
                    },
                    "type": "VaccinationEvent",
                    "healthProfessional": "883110000015376",
                    "countryOfVaccination": "GE",
                    "nextVaccinationDate": "2021-08-16T13:40:12Z",
                    "administeringCentre": "Praxis Sommergarten",
                    "batchNumber": "1626382736",
                    "order": "3/3",
                    "dateOfVaccination": "2021-06-23T13:40:12Z"
                  },
                  "cnf": {
                    "jwk": {
                      "kty": "EC",
                      "crv": "P-256",
                      "x": "TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc",
                      "y": "ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"
                    }
                  }
                }
               """.trimIndent().trim(),
            prettyJson.encodeToString(sdJwt.verify(sdJwtRfcIssuerKey))
        )
    }

    @Test
    fun testVerifySdJwtRfcAppendixA4KeyBinding() = runTest {
        val sdJwtKb =
            SdJwtKb.fromCompactSerialization(sdJwtRfcAppendixA4SdJwtKbCompactSerialization)
        assertEquals(
            """
                {
                  "@context": [
                    "https://www.w3.org/2018/credentials/v1",
                    "https://w3id.org/vaccination/v1"
                  ],
                  "type": [
                    "VerifiableCredential",
                    "VaccinationCertificate"
                  ],
                  "issuer": "https://example.com/issuer",
                  "issuanceDate": "2023-02-09T11:01:59Z",
                  "expirationDate": "2028-02-08T11:01:59Z",
                  "name": "COVID-19 Vaccination Certificate",
                  "description": "COVID-19 Vaccination Certificate",
                  "credentialSubject": {
                    "_sd": [
                      "1V_K-8lDQ8iFXBFXbZY9ehqR4HabWCi5T0ybIzZPeww",
                      "JzjLgtP29dP-B3td12P674gFmK2zy81HMtBgf6CJNWg",
                      "R2fGbfA07Z_YlkqmNZyma1xyyx1XstIiS6B1Ybl2JZ4",
                      "TCmzrl7K2gev_du7pcMIyzRLHp-Yeg-Fl_cxtrUvPxg",
                      "V7kJBLK78TmVDOmrfJ7ZuUPHuK_2cc7yZRa4qV1txwM",
                      "b0eUsvGP-ODDdFoY4NlzlXc3tDslWJtCJF75Nw8Oj_g",
                      "zJK_eSMXjwM8dXmMZLnI8FGM08zJ3_ubGeEMJ-5TBy0"
                    ],
                    "vaccine": {
                      "_sd": [
                        "1cF5hLwkhMNIaqfWJrXI7NMWedL-9f6Y2PA52yPjSZI",
                        "Hiy6WWueLD5bn16298tPv7GXhmldMDOTnBi-CZbphNo",
                        "Lb027q691jXXl-jC73vi8ebOj9smx3C-_og7gA4TBQE"
                      ],
                      "type": "Vaccine"
                    },
                    "recipient": {
                      "_sd": [
                        "1lSQBNY24q0Th6OGzthq-7-4l6cAaxrYXOGZpeW_lnA",
                        "3nzLq81M2oN06wdv1shHvOEJVxZ5KLmdDkHEDJABWEI",
                        "Pn1sWi06G4LJrnn-_RT0RbM_HTdxnPJQuX2fzWv_JOU",
                        "lF9uzdsw7HplGLc714Tr4WO7MGJza7tt7QFleCX4Itw"
                      ],
                      "type": "VaccineRecipient"
                    },
                    "type": "VaccinationEvent"
                  },
                  "_sd_alg": "sha-256",
                  "cnf": {
                    "jwk": {
                      "kty": "EC",
                      "crv": "P-256",
                      "x": "TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc",
                      "y": "ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"
                    }
                  }
                }
            """.trimIndent().trim(),
            prettyJson.encodeToString(sdJwtKb.sdJwt.jwtBody)
        )

        assertEquals(
            """
                [
                  [
                    "Pc33JM2LchcU_lHggv_ufQ",
                    "order",
                    "3/3"
                  ],
                  [
                    "AJx-095VPrpTtN4QMOqROA",
                    "dateOfVaccination",
                    "2021-06-23T13:40:12Z"
                  ],
                  [
                    "2GLC42sKQveCfGfryNRN9w",
                    "atcCode",
                    "J07BX03"
                  ],
                  [
                    "eluV5Og3gSNII8EYnsxA_A",
                    "medicinalProductName",
                    "COVID-19 Vaccine Moderna"
                  ]
                ]
            """.trimIndent().trim(),
            prettyPrintDisclosures(sdJwtKb.sdJwt.disclosures)
        )

        assertEquals(
            """
                {
                  "@context": [
                    "https://www.w3.org/2018/credentials/v1",
                    "https://w3id.org/vaccination/v1"
                  ],
                  "type": [
                    "VerifiableCredential",
                    "VaccinationCertificate"
                  ],
                  "issuer": "https://example.com/issuer",
                  "issuanceDate": "2023-02-09T11:01:59Z",
                  "expirationDate": "2028-02-08T11:01:59Z",
                  "name": "COVID-19 Vaccination Certificate",
                  "description": "COVID-19 Vaccination Certificate",
                  "credentialSubject": {
                    "vaccine": {
                      "type": "Vaccine",
                      "atcCode": "J07BX03",
                      "medicinalProductName": "COVID-19 Vaccine Moderna"
                    },
                    "recipient": {
                      "type": "VaccineRecipient"
                    },
                    "type": "VaccinationEvent",
                    "order": "3/3",
                    "dateOfVaccination": "2021-06-23T13:40:12Z"
                  },
                  "cnf": {
                    "jwk": {
                      "kty": "EC",
                      "crv": "P-256",
                      "x": "TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc",
                      "y": "ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"
                    }
                  }
                }
               """.trimIndent().trim(),
            prettyJson.encodeToString(
                sdJwtKb.verify(
                    issuerKey = sdJwtRfcIssuerKey,
                    checkNonce = { nonce -> nonce == "1234567890" },
                    checkAudience = { audience -> audience == "https://verifier.example.org" },
                    checkCreationTime = { creationTime -> creationTime.toEpochMilliseconds() == 1748454271000L }
                ))
        )
    }

    @Test
    fun testVerifyOther() = runTest {
        val sdJwt = SdJwt.fromCompactSerialization(
            compactSerialization =
                "eyJ4NWMiOlsiTUlJQzR6Q0NBb21nQXdJQkFnSUJEakFLQmdncWhrak9QUVFEQWpCak1Rc3dDUVlEVlFRR0V3SkVSVEVQTUEwR0ExVUVCd3dHUW1WeWJHbHVNUjB3R3dZRFZRUUtEQlJDZFc1a1pYTmtjblZqYTJWeVpXa2dSMjFpU0RFS01BZ0dBMVVFQ3d3QlNURVlNQllHQTFVRUF3d1BTVVIxYm1sdmJpQlVaWE4wSUVOQk1CNFhEVEkxTURFeU56RTFOVGswTWxvWERUSTJNRE13TXpFMU5UazBNbG93VGpFTE1Ba0dBMVVFQmhNQ1JFVXhIVEFiQmdOVkJBb01GRUoxYm1SbGMyUnlkV05yWlhKbGFTQkhiV0pJTVFvd0NBWURWUVFMREFGSk1SUXdFZ1lEVlFRRERBdFVaWE4wSUVsemMzVmxjakJaTUJNR0J5cUdTTTQ5QWdFR0NDcUdTTTQ5QXdFSEEwSUFCR2NFN0pPVU92VUwwYmZ0eXdzSEc0UWJKcDZ3c0ZhZ3E4NUpScmlXbUxzS1pjc1haS0I0QU52cW1YcUxocjJYN0JnS2ExOERCSEw3bllTMk9ONXlHdVdqZ2dGQk1JSUJQVEFkQmdOVkhRNEVGZ1FVNlR3dDV5eWNmMWpLOE1GQlpRbU5JbWR2Y3M0d0RBWURWUjBUQVFIL0JBSXdBREFPQmdOVkhROEJBZjhFQkFNQ0I0QXdnZHdHQTFVZEVRU0IxRENCMFlJVFpHVnRieTVpWkhJdGNISnZkRzkwZVhCbGM0WTBhSFIwY0hNNkx5OWtaVzF2TG1Ka2NpMXdjbTkwYjNSNWNHVnpMMmx6YzNWbGNpOTFibWwyWlhKemFYUjVibVYwZDI5eWE0WW1hSFIwY0hNNkx5OWtaVzF2TG1Ka2NpMXdjbTkwYjNSNWNHVnpMMmx6YzNWbGNpOXdhV1NHTEdoMGRIQnpPaTh2WkdWdGJ5NWlaSEl0Y0hKdmRHOTBlWEJsY3k5cGMzTjFaWEl2WW5WdVpHVnpZVzEwaGk1b2RIUndjem92TDJSbGJXOHVZbVJ5TFhCeWIzUnZkSGx3WlhNdmFYTnpkV1Z5TDJGeVltVnBkR2RsWW1WeU1COEdBMVVkSXdRWU1CYUFGRStXNno3YWpUdW1leCtZY0Zib05yVmVDMnRSTUFvR0NDcUdTTTQ5QkFNQ0EwZ0FNRVVDSUFHVDE4RTRRdThhT012MWI5V1dYMmlNM2drWlRSck14MlB4RzRxYTREeWhBaUVBeFVTTmUrdVNzTkJCSXh3b2I2K0RKMnVjN21USnp5aGlJQ2ZaR0J4MjNPOD0iLCJNSUlDTFRDQ0FkU2dBd0lCQWdJVU1ZVUhoR0Q5aFUvYzBFbzZtVzhyamplSit0MHdDZ1lJS29aSXpqMEVBd0l3WXpFTE1Ba0dBMVVFQmhNQ1JFVXhEekFOQmdOVkJBY01Ca0psY214cGJqRWRNQnNHQTFVRUNnd1VRblZ1WkdWelpISjFZMnRsY21WcElFZHRZa2d4Q2pBSUJnTlZCQXNNQVVreEdEQVdCZ05WQkFNTUQwbEVkVzVwYjI0Z1ZHVnpkQ0JEUVRBZUZ3MHlNekEzTVRNd09USTFNamhhRncwek16QTNNVEF3T1RJMU1qaGFNR014Q3pBSkJnTlZCQVlUQWtSRk1ROHdEUVlEVlFRSERBWkNaWEpzYVc0eEhUQWJCZ05WQkFvTUZFSjFibVJsYzJSeWRXTnJaWEpsYVNCSGJXSklNUW93Q0FZRFZRUUxEQUZKTVJnd0ZnWURWUVFEREE5SlJIVnVhVzl1SUZSbGMzUWdRMEV3V1RBVEJnY3Foa2pPUFFJQkJnZ3Foa2pPUFFNQkJ3TkNBQVNFSHo4WWpyRnlUTkhHTHZPMTRFQXhtOXloOGJLT2drVXpZV2NDMWN2ckpuNUpnSFlITXhaYk5NTzEzRWgwRXIyNzM4UVFPZ2VSb1pNSVRhb2RrZk5TbzJZd1pEQWRCZ05WSFE0RUZnUVVUNWJyUHRxTk82WjdINWh3VnVnMnRWNExhMUV3SHdZRFZSMGpCQmd3Rm9BVVQ1YnJQdHFOTzZaN0g1aHdWdWcydFY0TGExRXdFZ1lEVlIwVEFRSC9CQWd3QmdFQi93SUJBREFPQmdOVkhROEJBZjhFQkFNQ0FZWXdDZ1lJS29aSXpqMEVBd0lEUndBd1JBSWdZMERlcmRDeHQ0ekdQWW44eU5yRHhJV0NKSHB6cTRCZGpkc1ZOMm8xR1JVQ0lCMEtBN2JHMUZWQjFJaUs4ZDU3UUFMK1BHOVg1bGRLRzdFa29BbWhXVktlIl0sImtpZCI6ImJjMGRlZGE0NTU1NGVjYzNlZTQzNjA5YmEyMDc4MzIwMWY5NGEwOTYiLCJ0eXAiOiJkYytzZC1qd3QiLCJhbGciOiJFUzI1NiJ9.eyJfc2QiOlsiODQ5T1hCSnktcHZfNTk4UVhWcVFmVEp3X0tIdjlzOGdna25VMzBVaDZjayIsIlB6cTRsLUdBU2tlTV9kM09tS1lnQ0tUelU4T1FlNjZZbnFKal9XcUtPTGMiLCJiX3FLZXRVT3ppRXdPRl9LYVEyR0xoNXo5d2huYUVjNmtFdEFDdHlqSnZ3IiwiakVhd1FHRUVjU2RJWDRWbUtRS0J1dHQxRWJPVGc0QS1wcXJVbXlvOHFsRSIsImphSUpMSDc5MTYySVEydmZONTRBZ011VWxCNmx0OV80N1NsczlwUDUtQWsiLCJubEl4OXQxOXlrcEkxSm1pTF9mcmV4X0xVTnpMcEFUYXVZX0VXd09ES2ljIiwicDlXbTQxLUNsTy1acXNSVnNucnNUc3JlUGpoWGRqMnJUbFdJa2dqOUNsMCIsInZqZVFoSmJfU1J6NXY3TjY0NEd1bkczTkZQRURRY3RLZFQwN215ZjVLRzgiXSwidmN0IjoidXJuOmV1ZGk6cGlkOjEiLCJfc2RfYWxnIjoic2hhLTI1NiIsImlzcyI6Imh0dHBzOi8vZGVtby5iZHItcHJvdG90eXBlcy9pc3N1ZXIvcGlkIiwiY25mIjp7Imp3ayI6eyJrdHkiOiJFQyIsImNydiI6IlAtMjU2IiwieCI6IjRsbElYWVpJLVIzSWppMm5wRDAwWmdZc3gtQmtKamY4bnFSeFVrRndDUTAiLCJ5IjoiVlRBMFdRSFo1el96NDJvQ2RFWHdCakYxblpUdHdyUnBYODNMazgweTE0ZyJ9fSwiZXhwIjoxNzUzNzg3NjY1LCJpYXQiOjE3NDYwMTE2NjUsImFnZV9lcXVhbF9vcl9vdmVyIjp7Il9zZCI6WyI4c2ZoOFJPaHlRV00tcmR6el9pb2xBYnZZY21ncFdjRHFNdUVSWnZ0NTFjIiwiVkFvc0czU2ZYb0hmUFVWTmgtaGlCRlNIbnl4MWRoM1FzZm9xcURwcS1aRSJdfX0.5KKKPiTNxNDzagKzYnaolyRciOZgOHFwub33BUWetUt8UatNQcX3nc87lRR6X1hzFY3p5gKWyP0BAtTX_mZyGA~WyIwSmRWenhqT1BmcGdETU9KOUNSWkxRIiwiZmFtaWx5X25hbWUiLCJNVVNURVJNQU5OIl0~WyI5UWFPdGVra193ZmxzZkFheFRNWVp3IiwiZ2l2ZW5fbmFtZSIsIkVSSUtBIl0~WyJQMzVoUEtIWlZ0bTVacnp3MTMwV0RBIiwiYmlydGhkYXRlIiwiMjAwNi0wMi0yOCJd~WyJXeExqYVZ2eHozem1NUkl6bm1SbVRBIiwiY291bnRyeSIsIkJFUkxJTiJd~WyJWdjM4ZVM3YTB1aXJCbWEydDAwaDh3IiwibG9jYWxpdHkiLCJCRVJMSU4iXQ~WyJNVGVhZVZkVmVKa243Tm1GOFNSdU53IiwicmVnaW9uIiwiQkVSTElOIl0~WyJRSkt6WktUVldqaHo4dFhuVWFGZTJBIiwicGxhY2Vfb2ZfYmlydGgiLHsiX3NkIjpbIjVMNkJiUGIxU2tGSWdvQUZ6VXFzRGJqeHVzN3V0RFVPUHgwZ3FadXVLYmMiLCJIanBVd3pjcXNCeEgtUFdmRnJqc2x0UzVmM3pWUExGU1liZjNPYUZ1OGprIiwiTmtkTEJzX180M0ROSDNKd09UNll2UDhxbUc1em9OMDJBbHZNbmJTcDF6byJdfV0~WyJlVm9qMTRPQ1pPN0VaYVZGcHQybTRRIiwibmF0aW9uYWxpdGllcyIsW11d~WyJUbTVITUY0cmhhY0ltNV91WGxKbkhnIiwiZGF0ZV9vZl9leHBpcnkiLCIyMDI2LTEyLTMxIl0~WyIxTURKcDhZV193Qnp1QktNa0hKSExBIiwiMTgiLHRydWVd~WyI5QVRkUldEdGVuVnNiMF85MWRueENnIiwiMjEiLGZhbHNlXQ~WyJmMFItM0xSMzA0bG45WXVKeVlnUGRRIiwiaXNzdWluZ19hdXRob3JpdHkiLCJERSJd~WyJhQlpCd3hyT1Rjd0JZemVDeDRlenpRIiwiaXNzdWluZ19jb3VudHJ5IiwiREUiXQ~"
        )
        val embeddedIssuerKey = sdJwt.x5c!!.certificates.first().publicKey
        assertEquals(
            """
                {
                  "_sd": [
                    "849OXBJy-pv_598QXVqQfTJw_KHv9s8ggknU30Uh6ck",
                    "Pzq4l-GASkeM_d3OmKYgCKTzU8OQe66YnqJj_WqKOLc",
                    "b_qKetUOziEwOF_KaQ2GLh5z9whnaEc6kEtACtyjJvw",
                    "jEawQGEEcSdIX4VmKQKButt1EbOTg4A-pqrUmyo8qlE",
                    "jaIJLH79162IQ2vfN54AgMuUlB6lt9_47Sls9pP5-Ak",
                    "nlIx9t19ykpI1JmiL_frex_LUNzLpATauY_EWwODKic",
                    "p9Wm41-ClO-ZqsRVsnrsTsrePjhXdj2rTlWIkgj9Cl0",
                    "vjeQhJb_SRz5v7N644GunG3NFPEDQctKdT07myf5KG8"
                  ],
                  "vct": "urn:eudi:pid:1",
                  "_sd_alg": "sha-256",
                  "iss": "https://demo.bdr-prototypes/issuer/pid",
                  "cnf": {
                    "jwk": {
                      "kty": "EC",
                      "crv": "P-256",
                      "x": "4llIXYZI-R3Iji2npD00ZgYsx-BkJjf8nqRxUkFwCQ0",
                      "y": "VTA0WQHZ5z_z42oCdEXwBjF1nZTtwrRpX83Lk80y14g"
                    }
                  },
                  "exp": 1753787665,
                  "iat": 1746011665,
                  "age_equal_or_over": {
                    "_sd": [
                      "8sfh8ROhyQWM-rdzz_iolAbvYcmgpWcDqMuERZvt51c",
                      "VAosG3SfXoHfPUVNh-hiBFSHnyx1dh3QsfoqqDpq-ZE"
                    ]
                  }
                }
            """.trimIndent().trim(),
            prettyJson.encodeToString(sdJwt.jwtBody)
        )

        assertEquals(
            """
                [
                  [
                    "0JdVzxjOPfpgDMOJ9CRZLQ",
                    "family_name",
                    "MUSTERMANN"
                  ],
                  [
                    "9QaOtekk_wflsfAaxTMYZw",
                    "given_name",
                    "ERIKA"
                  ],
                  [
                    "P35hPKHZVtm5Zrzw130WDA",
                    "birthdate",
                    "2006-02-28"
                  ],
                  [
                    "WxLjaVvxz3zmMRIznmRmTA",
                    "country",
                    "BERLIN"
                  ],
                  [
                    "Vv38eS7a0uirBma2t00h8w",
                    "locality",
                    "BERLIN"
                  ],
                  [
                    "MTeaeVdVeJkn7NmF8SRuNw",
                    "region",
                    "BERLIN"
                  ],
                  [
                    "QJKzZKTVWjhz8tXnUaFe2A",
                    "place_of_birth",
                    {
                      "_sd": [
                        "5L6BbPb1SkFIgoAFzUqsDbjxus7utDUOPx0gqZuuKbc",
                        "HjpUwzcqsBxH-PWfFrjsltS5f3zVPLFSYbf3OaFu8jk",
                        "NkdLBs__43DNH3JwOT6YvP8qmG5zoN02AlvMnbSp1zo"
                      ]
                    }
                  ],
                  [
                    "eVoj14OCZO7EZaVFpt2m4Q",
                    "nationalities",
                    []
                  ],
                  [
                    "Tm5HMF4rhacIm5_uXlJnHg",
                    "date_of_expiry",
                    "2026-12-31"
                  ],
                  [
                    "1MDJp8YW_wBzuBKMkHJHLA",
                    "18",
                    true
                  ],
                  [
                    "9ATdRWDtenVsb0_91dnxCg",
                    "21",
                    false
                  ],
                  [
                    "f0R-3LR304ln9YuJyYgPdQ",
                    "issuing_authority",
                    "DE"
                  ],
                  [
                    "aBZBwxrOTcwBYzeCx4ezzQ",
                    "issuing_country",
                    "DE"
                  ]
                ]
            """.trimIndent().trim(),
            prettyPrintDisclosures(sdJwt.disclosures)
        )

        assertEquals(
            """
                {
                  "vct": "urn:eudi:pid:1",
                  "iss": "https://demo.bdr-prototypes/issuer/pid",
                  "cnf": {
                    "jwk": {
                      "kty": "EC",
                      "crv": "P-256",
                      "x": "4llIXYZI-R3Iji2npD00ZgYsx-BkJjf8nqRxUkFwCQ0",
                      "y": "VTA0WQHZ5z_z42oCdEXwBjF1nZTtwrRpX83Lk80y14g"
                    }
                  },
                  "exp": 1753787665,
                  "iat": 1746011665,
                  "age_equal_or_over": {
                    "21": false,
                    "18": true
                  },
                  "place_of_birth": {
                    "country": "BERLIN",
                    "region": "BERLIN",
                    "locality": "BERLIN"
                  },
                  "family_name": "MUSTERMANN",
                  "date_of_expiry": "2026-12-31",
                  "birthdate": "2006-02-28",
                  "given_name": "ERIKA",
                  "issuing_country": "DE",
                  "issuing_authority": "DE",
                  "nationalities": []
                }
            """.trimIndent().trim(),
            prettyJson.encodeToString(sdJwt.verify(embeddedIssuerKey))
        )
    }

    @Test
    fun testCreate() = runTest {
        val issuerKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val sdJwt = SdJwt.create(
            issuerKey = AsymmetricKey.anonymous(issuerKey, Algorithm.ESP256),
            kbKey = null,
            random = Random(0),
            claims = Json.parseToJsonElement(
                """
                    {
                      "given_name": "Erika",
                      "family_name": "Mustermann",
                      "age_birth_year": 1963,
                      "age_equal_or_over": {
                        "12": true,
                        "14": true,
                        "16": true,
                        "18": true,
                        "21": true,
                        "65": false
                      },
                      "nationalities": [
                        "DE",
                        "US",
                        "DK"
                      ]
                    }                    
                """.trimIndent().trim()
            ).jsonObject,
            nonSdClaims = Json.parseToJsonElement(
                """
                   {
                     "vct": "urn:eudi:pid:de:1",
                     "iss": "https://pid-issuer.bund.de.example"
                   }
                """.trimIndent().trim()
            ).jsonObject,
        )

        assertEquals(
            """
                {
                  "vct": "urn:eudi:pid:de:1",
                  "iss": "https://pid-issuer.bund.de.example",
                  "_sd": [
                    "7By1ZYnPqIm002hk803CGwHE2oOPTeVhFhP1LbZeDIo",
                    "tA1MbUtOb7DNrEl5-nZ9ycp1FMvGa1bywpB2H_sLcL0",
                    "IxHTcmPQxGkK7QLP3Y-aHl8IgMMYvHOLheOmiZ8-v14",
                    "L8PfuQ9a6MCXlqOpwPnepcZzAzGBOomP8z_KdJ29DNo",
                    "g1hFrw58GXGDplr7zhow1Y6cnGsDS9x-ocR62QglINg"
                  ],
                  "_sd_alg": "sha-256"
                }
            """.trimIndent().trim(),
            prettyJson.encodeToString(sdJwt.jwtBody)
        )

        assertEquals(
            """
                [
                  [
                    "LMK0jFCu_lOzl07ZHmtOqQ",
                    "given_name",
                    "Erika"
                  ],
                  [
                    "53vML1N_CwLv6GAwrCwxUw",
                    "family_name",
                    "Mustermann"
                  ],
                  [
                    "wKeWAvmlExDI7tmInUbvOw",
                    "age_birth_year",
                    1963
                  ],
                  [
                    "Cf-HXWT2yPIvr2IMcilpAA",
                    "12",
                    true
                  ],
                  [
                    "Vml25Rd2VJC86JxzOCo0Kw",
                    "14",
                    true
                  ],
                  [
                    "l1J5hbcVzU-JcvQonhGyLg",
                    "16",
                    true
                  ],
                  [
                    "UAfxWiEGSzdMfH8Z70q5Cw",
                    "18",
                    true
                  ],
                  [
                    "HYuz-QMe58l2GieOlzD_Kg",
                    "21",
                    true
                  ],
                  [
                    "c9bSh4D24cnb0UtII211fw",
                    "65",
                    false
                  ],
                  [
                    "3fmcSCNCxkGHyE43oiXe3g",
                    "age_equal_or_over",
                    {
                      "_sd": [
                        "05uahUW9clwm18BzECWj07NHKhgZ5fCqbCHGwod7Fmw",
                        "jOg0uBowidxdszcmz8PaLaklADgMgkD9ylRwvMIT9Kw",
                        "51EW28Po8yjEDdta1ylwPKQEm_pOPJUC7SI4Kf_iAOo",
                        "0U8TFOmeYpTEINAOL00hzAgUkd28sAhgwYylunV8XAg",
                        "XbobgnNiRnKgg04w55mvgXjcpXBnHdJfHvhIlszJs64",
                        "c9qyu4RFNp5r0pB7QWSwcPeBgw08ZQ-zS7G0IE_z7ck"
                      ]
                    }
                  ],
                  [
                    "yUpTzlSZ7Clfpz0eykbSnw",
                    "DE"
                  ],
                  [
                    "QyVu1oQpCqA0IvFunik-aQ",
                    "US"
                  ],
                  [
                    "NhBu7A2mB7_oVgTk42cPdw",
                    "DK"
                  ],
                  [
                    "FJ9ZnatPnIoKD2GTtP_7JQ",
                    "nationalities",
                    [
                      {
                        "...": "Gg_rF--hhVUPgoGoNCGo4tpP94TZ6jC1fgtgYwY8FW8"
                      },
                      {
                        "...": "HQesjd7LZyvIqL5TNxV8p1eNgckEkKwlQewZ2ZSZkXI"
                      },
                      {
                        "...": "Lq4W3DK4Plo9ImvkqnJts1vhaNVyAIfZ4KUSxtOyk4c"
                      }
                    ]
                  ]
                ]
            """.trimIndent().trim(),
            prettyPrintDisclosures(sdJwt.disclosures)
        )

        assertEquals(
            """
                {
                  "vct": "urn:eudi:pid:de:1",
                  "iss": "https://pid-issuer.bund.de.example",
                  "given_name": "Erika",
                  "family_name": "Mustermann",
                  "age_birth_year": 1963,
                  "age_equal_or_over": {
                    "12": true,
                    "14": true,
                    "16": true,
                    "18": true,
                    "21": true,
                    "65": false
                  },
                  "nationalities": [
                    "DE",
                    "US",
                    "DK"
                  ]
                }
            """.trimIndent().trim(),
            prettyJson.encodeToString(sdJwt.verify(issuerKey.publicKey))
        )
    }

    @Test
    fun testCreateFromMetadata() = runTest {
        val issuerKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val sdJwt = SdJwt.createFromMetadata(
            issuerKey = AsymmetricKey.anonymous(issuerKey, Algorithm.ESP256),
            kbKey = null,
            random = Random(0),
            claims = Json.parseToJsonElement(
                """
                    {
                      "given_name": "Erika",
                      "family_name": "Mustermann",
                      "age_birth_year": 1963,
                      "age_equal_or_over": {
                        "12": true,
                        "14": true,
                        "16": true,
                        "18": true,
                        "21": true,
                        "65": false,
                        "_sd": ${DisclosureMetadata.All.toJsonObject()}
                      },
                      "nationalities": [
                        "DE",
                        "US",
                        "DK"
                      ],
                     "vct": "urn:eudi:pid:de:1",
                     "iss": "https://pid-issuer.bund.de.example",
                     "_sd": ${
                        DisclosureMetadata(
                            claimNames = listOf(
                                "given_name",
                                "family_name",
                                "age_birth_year",
                                "age_equal_or_over",
                                "nationalities"
                            ),
                            arrayDisclosures = listOfArrayDisclosures("nationalities")
                        ).toJsonObject()
                }
                    }                    
                """.trimIndent().trim()
            ).jsonObject
        )

        assertEquals(
            """
                {
                  "vct": "urn:eudi:pid:de:1",
                  "iss": "https://pid-issuer.bund.de.example",
                  "_sd": [
                    "7By1ZYnPqIm002hk803CGwHE2oOPTeVhFhP1LbZeDIo",
                    "tA1MbUtOb7DNrEl5-nZ9ycp1FMvGa1bywpB2H_sLcL0",
                    "IxHTcmPQxGkK7QLP3Y-aHl8IgMMYvHOLheOmiZ8-v14",
                    "L8PfuQ9a6MCXlqOpwPnepcZzAzGBOomP8z_KdJ29DNo",
                    "g1hFrw58GXGDplr7zhow1Y6cnGsDS9x-ocR62QglINg"
                  ],
                  "_sd_alg": "sha-256"
                }
            """.trimIndent().trim(),
            prettyJson.encodeToString(sdJwt.jwtBody)
        )

        assertEquals(
            """
                [
                  [
                    "LMK0jFCu_lOzl07ZHmtOqQ",
                    "given_name",
                    "Erika"
                  ],
                  [
                    "53vML1N_CwLv6GAwrCwxUw",
                    "family_name",
                    "Mustermann"
                  ],
                  [
                    "wKeWAvmlExDI7tmInUbvOw",
                    "age_birth_year",
                    1963
                  ],
                  [
                    "Cf-HXWT2yPIvr2IMcilpAA",
                    "12",
                    true
                  ],
                  [
                    "Vml25Rd2VJC86JxzOCo0Kw",
                    "14",
                    true
                  ],
                  [
                    "l1J5hbcVzU-JcvQonhGyLg",
                    "16",
                    true
                  ],
                  [
                    "UAfxWiEGSzdMfH8Z70q5Cw",
                    "18",
                    true
                  ],
                  [
                    "HYuz-QMe58l2GieOlzD_Kg",
                    "21",
                    true
                  ],
                  [
                    "c9bSh4D24cnb0UtII211fw",
                    "65",
                    false
                  ],
                  [
                    "3fmcSCNCxkGHyE43oiXe3g",
                    "age_equal_or_over",
                    {
                      "_sd": [
                        "05uahUW9clwm18BzECWj07NHKhgZ5fCqbCHGwod7Fmw",
                        "jOg0uBowidxdszcmz8PaLaklADgMgkD9ylRwvMIT9Kw",
                        "51EW28Po8yjEDdta1ylwPKQEm_pOPJUC7SI4Kf_iAOo",
                        "0U8TFOmeYpTEINAOL00hzAgUkd28sAhgwYylunV8XAg",
                        "XbobgnNiRnKgg04w55mvgXjcpXBnHdJfHvhIlszJs64",
                        "c9qyu4RFNp5r0pB7QWSwcPeBgw08ZQ-zS7G0IE_z7ck"
                      ]
                    }
                  ],
                  [
                    "yUpTzlSZ7Clfpz0eykbSnw",
                    "DE"
                  ],
                  [
                    "QyVu1oQpCqA0IvFunik-aQ",
                    "US"
                  ],
                  [
                    "NhBu7A2mB7_oVgTk42cPdw",
                    "DK"
                  ],
                  [
                    "FJ9ZnatPnIoKD2GTtP_7JQ",
                    "nationalities",
                    [
                      {
                        "...": "Gg_rF--hhVUPgoGoNCGo4tpP94TZ6jC1fgtgYwY8FW8"
                      },
                      {
                        "...": "HQesjd7LZyvIqL5TNxV8p1eNgckEkKwlQewZ2ZSZkXI"
                      },
                      {
                        "...": "Lq4W3DK4Plo9ImvkqnJts1vhaNVyAIfZ4KUSxtOyk4c"
                      }
                    ]
                  ]
                ]
            """.trimIndent().trim(),
            prettyPrintDisclosures(sdJwt.disclosures)
        )

        assertEquals(
            """
                {
                  "vct": "urn:eudi:pid:de:1",
                  "iss": "https://pid-issuer.bund.de.example",
                  "given_name": "Erika",
                  "family_name": "Mustermann",
                  "age_birth_year": 1963,
                  "age_equal_or_over": {
                    "12": true,
                    "14": true,
                    "16": true,
                    "18": true,
                    "21": true,
                    "65": false
                  },
                  "nationalities": [
                    "DE",
                    "US",
                    "DK"
                  ]
                }
            """.trimIndent().trim(),
            prettyJson.encodeToString(sdJwt.verify(issuerKey.publicKey))
        )
    }

    @Test
    fun testCreateFromMetadata_partialSubDisclosures_disclosesCorrectly() = runTest {
        val issuerKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val sdJwt = SdJwt.createFromMetadata(
            issuerKey = AsymmetricKey.anonymous(issuerKey, Algorithm.ESP256),
            kbKey = null,
            random = Random(0),
            claims = Json.parseToJsonElement(
                """
                    {
                      "given_name": "Erika",
                      "family_name": "Mustermann",
                      "age_birth_year": 1963,
                      "age_equal_or_over": {
                        "12": true,
                        "14": true,
                        "16": true,
                        "18": true,
                        "21": true,
                        "65": false,
                        "_sd": ${DisclosureMetadata(claimNames = listOf("12", "14", "21")).toJsonObject()}
                      },
                      "nationalities": [
                        "DE",
                        "US",
                        "DK"
                      ],
                     "vct": "urn:eudi:pid:de:1",
                     "iss": "https://pid-issuer.bund.de.example",
                     "_sd": ${
                         DisclosureMetadata(
                             claimNames = listOf(
                                 "given_name",
                                 "family_name",
                                 "age_birth_year",
                                 "age_equal_or_over",
                                 ),
                             arrayDisclosures = listOf(
                                 DisclosureMetadata.ArrayDisclosure(
                                     "nationalities",
                                     listOf(0, 2)
                                 )
                             )
                         ).toJsonObject()
                     }
                    }                    
                """.trimIndent().trim()
            ).jsonObject
        )

        assertEquals(
            """
                {
                  "nationalities": [
                    {
                      "...": "i9PL9FRk1uYL25rsEnLhLTFpcyRKAYt1NsD8-ZyLWXg"
                    },
                    "US",
                    {
                      "...": "ReUJI-7K8Q-cGqRaP7YkFwLnkmbhosoMnq31WmnmIN0"
                    }
                  ],
                  "vct": "urn:eudi:pid:de:1",
                  "iss": "https://pid-issuer.bund.de.example",
                  "_sd": [
                    "7By1ZYnPqIm002hk803CGwHE2oOPTeVhFhP1LbZeDIo",
                    "tA1MbUtOb7DNrEl5-nZ9ycp1FMvGa1bywpB2H_sLcL0",
                    "IxHTcmPQxGkK7QLP3Y-aHl8IgMMYvHOLheOmiZ8-v14",
                    "rr8pjsZQ_FsrGvojK9vnUsri1DLkAw-dbFU7sohyz1s"
                  ],
                  "_sd_alg": "sha-256"
                }
            """.trimIndent().trim(),
            prettyJson.encodeToString(sdJwt.jwtBody)
        )

        assertEquals(
            """
                [
                  [
                    "LMK0jFCu_lOzl07ZHmtOqQ",
                    "given_name",
                    "Erika"
                  ],
                  [
                    "53vML1N_CwLv6GAwrCwxUw",
                    "family_name",
                    "Mustermann"
                  ],
                  [
                    "wKeWAvmlExDI7tmInUbvOw",
                    "age_birth_year",
                    1963
                  ],
                  [
                    "Cf-HXWT2yPIvr2IMcilpAA",
                    "12",
                    true
                  ],
                  [
                    "Vml25Rd2VJC86JxzOCo0Kw",
                    "14",
                    true
                  ],
                  [
                    "l1J5hbcVzU-JcvQonhGyLg",
                    "21",
                    true
                  ],
                  [
                    "UAfxWiEGSzdMfH8Z70q5Cw",
                    "age_equal_or_over",
                    {
                      "16": true,
                      "18": true,
                      "65": false,
                      "_sd": [
                        "05uahUW9clwm18BzECWj07NHKhgZ5fCqbCHGwod7Fmw",
                        "jOg0uBowidxdszcmz8PaLaklADgMgkD9ylRwvMIT9Kw",
                        "dbU7RwEAQNt91q2EXLfYYp3kzKozMA4YESex5wgzKes"
                      ]
                    }
                  ],
                  [
                    "HYuz-QMe58l2GieOlzD_Kg",
                    "DE"
                  ],
                  [
                    "c9bSh4D24cnb0UtII211fw",
                    "DK"
                  ]
                ]
            """.trimIndent().trim(),
            prettyPrintDisclosures(sdJwt.disclosures)
        )

        assertEquals(
            """
                {
                  "nationalities": [
                    "DE",
                    "US",
                    "DK"
                  ],
                  "vct": "urn:eudi:pid:de:1",
                  "iss": "https://pid-issuer.bund.de.example",
                  "given_name": "Erika",
                  "family_name": "Mustermann",
                  "age_birth_year": 1963,
                  "age_equal_or_over": {
                    "16": true,
                    "18": true,
                    "65": false,
                    "12": true,
                    "14": true,
                    "21": true
                  }
                }
            """.trimIndent().trim(),
            prettyJson.encodeToString(sdJwt.verify(issuerKey.publicKey))
        )
    }

    // Check that no filter produces the same SD-JWT.
    @Test
    fun testFilterAll() = runTest {
        val filteredSdJwt =
            SdJwt.fromCompactSerialization(sdJwtRfcAppendixA3SdJwtCompactSerialization)
                .filter { path: JsonArray, value: JsonElement -> true }
        assertEquals(
            filteredSdJwt.compactSerialization,
            sdJwtRfcAppendixA3SdJwtCompactSerialization
        )
        assertEquals(
            """
                [
                  [
                    "2GLC42sKQveCfGfryNRN9w",
                    "given_name",
                    "Erika"
                  ],
                  [
                    "eluV5Og3gSNII8EYnsxA_A",
                    "family_name",
                    "Mustermann"
                  ],
                  [
                    "6Ij7tM-a5iVPGboS5tmvVA",
                    "birthdate",
                    "1963-08-12"
                  ],
                  [
                    "eI8ZWm9QnKPpNPeNenHdhQ",
                    "street_address",
                    "Heidestraße 17"
                  ],
                  [
                    "Qg_O64zqAxe412a108iroA",
                    "locality",
                    "Köln"
                  ],
                  [
                    "AJx-095VPrpTtN4QMOqROA",
                    "postal_code",
                    "51147"
                  ],
                  [
                    "Pc33JM2LchcU_lHggv_ufQ",
                    "country",
                    "DE"
                  ],
                  [
                    "G02NSrQfjFXQ7Io09syajA",
                    "address",
                    {
                      "_sd": [
                        "ALZERsSn5WNiEXdCksW8I5qQw3_NpAnRqpSAZDudgw8",
                        "D__W_uYcvRz3tvUnIJvBDHiTc7C__qHd0xNKwIs_w9k",
                        "eBpCXU1J5dhH2g4t8QYNW5ExS9AxUVblUodoLYoPho0",
                        "xOPy9-gJALK6UbWKFLR85cOByUD3AbNwFg3I3YfQE_I"
                      ]
                    }
                  ],
                  [
                    "lklxF5jMYlGTPUovMNIvCA",
                    "nationalities",
                    [
                      "DE"
                    ]
                  ],
                  [
                    "nPuoQnkRFq3BIeAm7AnXFA",
                    "sex",
                    2
                  ],
                  [
                    "5bPs1IquZNa0hkaFzzzZNw",
                    "birth_family_name",
                    "Gabler"
                  ],
                  [
                    "5a2W0_NrlEZzfqmk_7Pq-w",
                    "locality",
                    "Berlin"
                  ],
                  [
                    "y1sVU5wdfJahVdgwPgS7RQ",
                    "country",
                    "DE"
                  ],
                  [
                    "HbQ4X8srVW3QDxnIJdqyOA",
                    "place_of_birth",
                    {
                      "_sd": [
                        "KUViaaLnY5jSML90G29OOLENPbbXfhSjSPMjZaGkxAE",
                        "YbsT0S76VqXCVsd1jUSlwKPDgmALeB1uZclFHXf-USQ"
                      ]
                    }
                  ],
                  [
                    "C9GSoujviJquEgYfojCb1A",
                    "12",
                    true
                  ],
                  [
                    "kx5kF17V-x0JmwUx9vgvtw",
                    "14",
                    true
                  ],
                  [
                    "H3o1uswP760Fi2yeGdVCEQ",
                    "16",
                    true
                  ],
                  [
                    "OBKlTVlvLg-AdwqYGbP8ZA",
                    "18",
                    true
                  ],
                  [
                    "M0Jb57t41ubrkSuyrDT3xA",
                    "21",
                    true
                  ],
                  [
                    "DsmtKNgpV4dAHpjrcaosAw",
                    "65",
                    false
                  ],
                  [
                    "eK5o5pHfgupPpltj1qhAJw",
                    "age_equal_or_over",
                    {
                      "_sd": [
                        "1tEiyzPRYOKsf7SsYGMgPZKsOT1lQZRxHXA0r5_Bwkk",
                        "CVKnly5P90yJs3EwtxQiOtUczaXCYNA4IczRaohrMDg",
                        "a44-g2Gr8_3AmJw2XZ8kI1y0Qz_ze9iOcW2W3RLpXGg",
                        "gkvy0FuvBBvj0hs2ZNwxcqOlf8mu2-kCE7-Nb2QxuBU",
                        "hrY4HnmF5b5JwC9eTzaFCUceIQAaIdhrqUXQNCWbfZI",
                        "y6SFrVFRyq50IbRJviTZqqjQWz0tLiuCmMeO0KqazGI"
                      ]
                    }
                  ],
                  [
                    "j7ADdb0UVb0Li0ciPcP0ew",
                    "age_in_years",
                    62
                  ],
                  [
                    "WpxJrFuX8uSi2p4ht09jvw",
                    "age_birth_year",
                    1963
                  ],
                  [
                    "atSmFACYMbJVKD05o3JgtQ",
                    "issuance_date",
                    "2020-03-11"
                  ],
                  [
                    "4KyR32oIZt-zkWvFqbULKg",
                    "expiry_date",
                    "2030-03-12"
                  ],
                  [
                    "chBCsyhyh-J86I-awQDiCQ",
                    "issuing_authority",
                    "DE"
                  ],
                  [
                    "flNP1ncMz9Lg-c9qMIz_9g",
                    "issuing_country",
                    "DE"
                  ]
                ]
            """.trimIndent().trim(),
            prettyPrintDisclosures(filteredSdJwt.disclosures)
        )
        assertEquals(
            """
                {
                  "iss": "https://pid-issuer.bund.de.example",
                  "iat": 1683000000,
                  "exp": 1883000000,
                  "vct": "urn:eudi:pid:de:1",
                  "cnf": {
                    "jwk": {
                      "kty": "EC",
                      "crv": "P-256",
                      "x": "TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc",
                      "y": "ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"
                    }
                  },
                  "given_name": "Erika",
                  "place_of_birth": {
                    "locality": "Berlin",
                    "country": "DE"
                  },
                  "age_equal_or_over": {
                    "21": true,
                    "18": true,
                    "65": false,
                    "12": true,
                    "16": true,
                    "14": true
                  },
                  "issuing_authority": "DE",
                  "expiry_date": "2030-03-12",
                  "sex": 2,
                  "family_name": "Mustermann",
                  "birth_family_name": "Gabler",
                  "birthdate": "1963-08-12",
                  "age_birth_year": 1963,
                  "address": {
                    "street_address": "Heidestraße 17",
                    "locality": "Köln",
                    "country": "DE",
                    "postal_code": "51147"
                  },
                  "issuance_date": "2020-03-11",
                  "age_in_years": 62,
                  "issuing_country": "DE",
                  "nationalities": [
                    "DE"
                  ]
                }
            """.trimIndent().trim(),
            prettyJson.encodeToString(filteredSdJwt.verify(sdJwtRfcIssuerKey))
        )
    }

    // Check that filtering all includes only the always disclosed elements.
    @Test
    fun testFilterNone() = runTest {
        val filteredSdJwt =
            SdJwt.fromCompactSerialization(sdJwtRfcAppendixA3SdJwtCompactSerialization)
                .filter { path: JsonArray, value: JsonElement -> false }
        assertEquals(
            """
                []
            """.trimIndent().trim(),
            prettyPrintDisclosures(filteredSdJwt.disclosures)
        )
        assertEquals(
            """
                {
                  "iss": "https://pid-issuer.bund.de.example",
                  "iat": 1683000000,
                  "exp": 1883000000,
                  "vct": "urn:eudi:pid:de:1",
                  "cnf": {
                    "jwk": {
                      "kty": "EC",
                      "crv": "P-256",
                      "x": "TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc",
                      "y": "ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"
                    }
                  }
                }
            """.trimIndent().trim(),
            prettyJson.encodeToString(
                filteredSdJwt.verify(sdJwtRfcIssuerKey)
            )
        )
    }

    // Check filtering on "given_name".
    @Test
    fun testFilterGivenNameOnly() = runTest {
        val filteredSdJwt =
            SdJwt.fromCompactSerialization(sdJwtRfcAppendixA3SdJwtCompactSerialization)
                .filter { path: JsonArray, value: JsonElement ->
                    path.size == 1 && path[0].jsonPrimitive.content == "given_name"
                }
        assertEquals(
            """
                [
                  [
                    "2GLC42sKQveCfGfryNRN9w",
                    "given_name",
                    "Erika"
                  ]
                ]
            """.trimIndent().trim(),
            prettyPrintDisclosures(filteredSdJwt.disclosures)
        )
        assertEquals(
            """
                {
                  "iss": "https://pid-issuer.bund.de.example",
                  "iat": 1683000000,
                  "exp": 1883000000,
                  "vct": "urn:eudi:pid:de:1",
                  "cnf": {
                    "jwk": {
                      "kty": "EC",
                      "crv": "P-256",
                      "x": "TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc",
                      "y": "ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"
                    }
                  },
                  "given_name": "Erika"
                }
            """.trimIndent().trim(),
            prettyJson.encodeToString(filteredSdJwt.verify(sdJwtRfcIssuerKey))
        )
    }

    // Check filtering on "address.locality" - this demonstrates that `filter()` tops
    // off the list of disclosures as needed, that is, the disclosure for both "address.locality"
    // and also "address" is included EVEN when only "address.locality" was requested.
    //
    @Test
    fun testFilterTopOffWorks() = runTest {
        val filteredSdJwt =
            SdJwt.fromCompactSerialization(sdJwtRfcAppendixA3SdJwtCompactSerialization)
                .filter { path: JsonArray, value: JsonElement ->
                    path.size == 2 && path[0].jsonPrimitive.content == "address" && path[1].jsonPrimitive.content == "locality"
                }
        assertEquals(
            """
                [
                  [
                    "Qg_O64zqAxe412a108iroA",
                    "locality",
                    "Köln"
                  ],
                  [
                    "G02NSrQfjFXQ7Io09syajA",
                    "address",
                    {
                      "_sd": [
                        "ALZERsSn5WNiEXdCksW8I5qQw3_NpAnRqpSAZDudgw8",
                        "D__W_uYcvRz3tvUnIJvBDHiTc7C__qHd0xNKwIs_w9k",
                        "eBpCXU1J5dhH2g4t8QYNW5ExS9AxUVblUodoLYoPho0",
                        "xOPy9-gJALK6UbWKFLR85cOByUD3AbNwFg3I3YfQE_I"
                      ]
                    }
                  ]
                ]
            """.trimIndent().trim(),
            prettyPrintDisclosures(filteredSdJwt.disclosures)
        )
        assertEquals(
            """
                {
                  "iss": "https://pid-issuer.bund.de.example",
                  "iat": 1683000000,
                  "exp": 1883000000,
                  "vct": "urn:eudi:pid:de:1",
                  "cnf": {
                    "jwk": {
                      "kty": "EC",
                      "crv": "P-256",
                      "x": "TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc",
                      "y": "ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"
                    }
                  },
                  "address": {
                    "locality": "Köln"
                  }
                }
            """.trimIndent().trim(),
            prettyJson.encodeToString(filteredSdJwt.verify(sdJwtRfcIssuerKey))
        )
    }

    // Check filtering using paths on top-level claims.
    @Test
    fun testFilterOnPaths() = runTest {
        val filteredSdJwt =
            SdJwt.fromCompactSerialization(sdJwtRfcAppendixA3SdJwtCompactSerialization)
                .filter(
                    listOf(
                        JsonArray(listOf(JsonPrimitive("given_name"))),
                        JsonArray(listOf(JsonPrimitive("address"))),
                    )
                )
        assertEquals(
            """
                [
                  [
                    "2GLC42sKQveCfGfryNRN9w",
                    "given_name",
                    "Erika"
                  ],
                  [
                    "eI8ZWm9QnKPpNPeNenHdhQ",
                    "street_address",
                    "Heidestraße 17"
                  ],
                  [
                    "Qg_O64zqAxe412a108iroA",
                    "locality",
                    "Köln"
                  ],
                  [
                    "AJx-095VPrpTtN4QMOqROA",
                    "postal_code",
                    "51147"
                  ],
                  [
                    "Pc33JM2LchcU_lHggv_ufQ",
                    "country",
                    "DE"
                  ],
                  [
                    "G02NSrQfjFXQ7Io09syajA",
                    "address",
                    {
                      "_sd": [
                        "ALZERsSn5WNiEXdCksW8I5qQw3_NpAnRqpSAZDudgw8",
                        "D__W_uYcvRz3tvUnIJvBDHiTc7C__qHd0xNKwIs_w9k",
                        "eBpCXU1J5dhH2g4t8QYNW5ExS9AxUVblUodoLYoPho0",
                        "xOPy9-gJALK6UbWKFLR85cOByUD3AbNwFg3I3YfQE_I"
                      ]
                    }
                  ]
                ]
            """.trimIndent().trim(),
            prettyPrintDisclosures(filteredSdJwt.disclosures)
        )
        assertEquals(
            """
                {
                  "iss": "https://pid-issuer.bund.de.example",
                  "iat": 1683000000,
                  "exp": 1883000000,
                  "vct": "urn:eudi:pid:de:1",
                  "cnf": {
                    "jwk": {
                      "kty": "EC",
                      "crv": "P-256",
                      "x": "TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc",
                      "y": "ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"
                    }
                  },
                  "given_name": "Erika",
                  "address": {
                    "street_address": "Heidestraße 17",
                    "locality": "Köln",
                    "country": "DE",
                    "postal_code": "51147"
                  }
                }
            """.trimIndent().trim(),
            prettyJson.encodeToString(filteredSdJwt.verify(sdJwtRfcIssuerKey))
        )
    }

    // Check filtering using paths into an object.
    @Test
    fun testFilterOnPathsIntoObject() = runTest {
        val filteredSdJwt =
            SdJwt.fromCompactSerialization(sdJwtRfcAppendixA3SdJwtCompactSerialization)
                .filter(
                    listOf(
                        JsonArray(listOf(JsonPrimitive("given_name"))),
                        JsonArray(listOf(JsonPrimitive("address"), JsonPrimitive("locality"))),
                        JsonArray(listOf(JsonPrimitive("address"), JsonPrimitive("country"))),
                    )
                )
        assertEquals(
            """
                [
                  [
                    "2GLC42sKQveCfGfryNRN9w",
                    "given_name",
                    "Erika"
                  ],
                  [
                    "Qg_O64zqAxe412a108iroA",
                    "locality",
                    "Köln"
                  ],
                  [
                    "Pc33JM2LchcU_lHggv_ufQ",
                    "country",
                    "DE"
                  ],
                  [
                    "G02NSrQfjFXQ7Io09syajA",
                    "address",
                    {
                      "_sd": [
                        "ALZERsSn5WNiEXdCksW8I5qQw3_NpAnRqpSAZDudgw8",
                        "D__W_uYcvRz3tvUnIJvBDHiTc7C__qHd0xNKwIs_w9k",
                        "eBpCXU1J5dhH2g4t8QYNW5ExS9AxUVblUodoLYoPho0",
                        "xOPy9-gJALK6UbWKFLR85cOByUD3AbNwFg3I3YfQE_I"
                      ]
                    }
                  ]
                ]
            """.trimIndent().trim(),
            prettyPrintDisclosures(filteredSdJwt.disclosures)
        )
        assertEquals(
            """
                {
                  "iss": "https://pid-issuer.bund.de.example",
                  "iat": 1683000000,
                  "exp": 1883000000,
                  "vct": "urn:eudi:pid:de:1",
                  "cnf": {
                    "jwk": {
                      "kty": "EC",
                      "crv": "P-256",
                      "x": "TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc",
                      "y": "ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"
                    }
                  },
                  "given_name": "Erika",
                  "address": {
                    "locality": "Köln",
                    "country": "DE"
                  }
                }
            """.trimIndent().trim(),
            prettyJson.encodeToString(filteredSdJwt.verify(sdJwtRfcIssuerKey))
        )
    }

    // Check filtering using paths into an array.
    @Test
    fun testFilterOnPathsIntoArrayWhole() = runTest {
        val filteredSdJwt =
            SdJwt.fromCompactSerialization(sdJwtRfcSection51SdJwtCompactSerialization)
                .filter(
                    listOf(
                        JsonArray(listOf(JsonPrimitive("given_name"))),
                        JsonArray(listOf(JsonPrimitive("nationalities"))),
                    )
                )
        assertEquals(
            """
                [
                  [
                    "2GLC42sKQveCfGfryNRN9w",
                    "given_name",
                    "John"
                  ],
                  [
                    "lklxF5jMYlGTPUovMNIvCA",
                    "US"
                  ],
                  [
                    "nPuoQnkRFq3BIeAm7AnXFA",
                    "DE"
                  ]
                ]
            """.trimIndent().trim(),
            prettyPrintDisclosures(filteredSdJwt.disclosures)
        )
        assertEquals(
            """
                {
                  "iss": "https://issuer.example.com",
                  "iat": 1683000000,
                  "exp": 1883000000,
                  "sub": "user_42",
                  "nationalities": [
                    "US",
                    "DE"
                  ],
                  "cnf": {
                    "jwk": {
                      "kty": "EC",
                      "crv": "P-256",
                      "x": "TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc",
                      "y": "ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"
                    }
                  },
                  "given_name": "John"
                }
            """.trimIndent().trim(),
            prettyJson.encodeToString(filteredSdJwt.verify(sdJwtRfcIssuerKey))
        )
    }

    // Check filtering using paths into an array.
    @Test
    fun testFilterOnPathsIntoArray() = runTest {
        val filteredSdJwt =
            SdJwt.fromCompactSerialization(sdJwtRfcSection51SdJwtCompactSerialization)
                .filter(
                    listOf(
                        JsonArray(listOf(JsonPrimitive("given_name"))),
                        JsonArray(listOf(JsonPrimitive("nationalities"), JsonPrimitive(0))),
                    )
                )
        assertEquals(
            """
                [
                  [
                    "2GLC42sKQveCfGfryNRN9w",
                    "given_name",
                    "John"
                  ],
                  [
                    "lklxF5jMYlGTPUovMNIvCA",
                    "US"
                  ]
                ]
            """.trimIndent().trim(),
            prettyPrintDisclosures(filteredSdJwt.disclosures)
        )
        assertEquals(
            """
                {
                  "iss": "https://issuer.example.com",
                  "iat": 1683000000,
                  "exp": 1883000000,
                  "sub": "user_42",
                  "nationalities": [
                    "US"
                  ],
                  "cnf": {
                    "jwk": {
                      "kty": "EC",
                      "crv": "P-256",
                      "x": "TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc",
                      "y": "ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"
                    }
                  },
                  "given_name": "John"
                }
            """.trimIndent().trim(),
            prettyJson.encodeToString(filteredSdJwt.verify(sdJwtRfcIssuerKey))
        )
    }

    // Check filtering using paths into an array.
    @Test
    fun testFilterOnPathsIntoArray2() = runTest {
        val filteredSdJwt =
            SdJwt.fromCompactSerialization(sdJwtRfcSection51SdJwtCompactSerialization)
                .filter(
                    listOf(
                        JsonArray(listOf(JsonPrimitive("given_name"))),
                        JsonArray(listOf(JsonPrimitive("nationalities"), JsonPrimitive(1))),
                    )
                )
        assertEquals(
            """
                [
                  [
                    "2GLC42sKQveCfGfryNRN9w",
                    "given_name",
                    "John"
                  ],
                  [
                    "nPuoQnkRFq3BIeAm7AnXFA",
                    "DE"
                  ]
                ]
            """.trimIndent().trim(),
            prettyPrintDisclosures(filteredSdJwt.disclosures)
        )
        assertEquals(
            """
                {
                  "iss": "https://issuer.example.com",
                  "iat": 1683000000,
                  "exp": 1883000000,
                  "sub": "user_42",
                  "nationalities": [
                    "DE"
                  ],
                  "cnf": {
                    "jwk": {
                      "kty": "EC",
                      "crv": "P-256",
                      "x": "TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc",
                      "y": "ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"
                    }
                  },
                  "given_name": "John"
                }
            """.trimIndent().trim(),
            prettyJson.encodeToString(filteredSdJwt.verify(sdJwtRfcIssuerKey))
        )
    }

    @Test
    fun testObjectNotDisclosed() = runTest {
        // This is a SD-JWT from the issuer in https://github.com/openwallet-foundation/multipaz/issues/1742
        // which has a single disclosure for the object `age_equal_or_over` like this:
        //
        //  Key: age_equal_or_over
        //  Value: { "12": true, "14": true, "16": true, "18": true, "21": true, "65": false }
        //
        val sdJwt = SdJwt.fromCompactSerialization(
            "eyJ0eXAiOiJkYytzZC1qd3QiLCJhbGciOiJFUzI1NiIsIng1YyI6WyJNSUlCMERDQ0FYYWdBd0lCQWdJUUF4NmMyWXhZRlFaNTdFTHJMa0RCWnpBS0JnZ3Foa2pPUFFRREFqQXFNUXN3Q1FZRFZRUUdFd0pFUlRFYk1Ca0dBMVVFQXhNU1VHeGhlV2R5YjNWdVpDQlNiMjkwSUVOQk1CNFhEVEkyTURVeU1UQTRNemd4T0ZvWERUSTNNRFV5TVRBNE16Z3hPRm93SWpFTE1Ba0dBMVVFQmhNQ1JFVXhFekFSQmdOVkJBTVRDbEJzWVhsbmNtOTFibVF3V1RBVEJnY3Foa2pPUFFJQkJnZ3Foa2pPUFFNQkJ3TkNBQVQ2N1dEeWpCZmhZSVYxSXA5NVZaQnMxWjd1RFNKOXZwREpZODdSZXZ3OGkveW1xWUtZRVhQZEFPbkd5YWNidFBsTzJJVEtUSmIrWDhDa0xBTmUxcUxpbzRHRk1JR0NNQ0lHQTFVZEVRUWJNQm1DRjJWMVpHbHdiRzh1WlhWa2FTMTNZV3hzWlhRdVpHVjJNQXdHQTFVZEV3RUIvd1FDTUFBd0RnWURWUjBQQVFIL0JBUURBZ1dnTUIwR0ExVWREZ1FXQkJUY2hhNE10bFIxdjE1WlNRSEN5L2lVVlFqYm5qQWZCZ05WSFNNRUdEQVdnQlR6SE1CNU43K2dZUEI4NGxSZmMxRVJpemFaakRBS0JnZ3Foa2pPUFFRREFnTklBREJGQWlFQTc0NHhVVnVnV2FzWms2RGpMclhqdDF2anNWQUZXZzZodGN5VW1xSEp1bGdDSUZJdjVxZkJ6QnArVE41bFJyVVdNQXAzc0YrQmFkZmUvWllxTmRJRFg0Q0giXX0.eyJpc3MiOiJodHRwczovL2V1ZGlwbG8uZXVkaS13YWxsZXQuZGV2L2lzc3VlcnMvcGxheWdyb3VuZCIsImlhdCI6MTc3OTgwODcxMywiZXhwIjoxNzgwNDEzNTEzLCJ2Y3QiOiJ1cm46ZXVkaTpwaWQ6ZGU6MSIsImNuZiI6eyJqd2siOnsia3R5IjoiRUMiLCJjcnYiOiJQLTI1NiIsIngiOiJjSkxLYTdHSlZKdHoxS1ItUVd0cGFmTjRCZVVoV1BsdnRpZWRjRHNqSjdnIiwieSI6ImFfYWVsOFZpT1Faa3BfNHlOejdzSGNLMmt5b3pSVHZjVmRzaHVhanJkQ2ciLCJraWQiOiI4ZnhveWdMX2lLZUQifX0sInN0YXR1cyI6eyJzdGF0dXNfbGlzdCI6eyJpZHgiOjI4OTYsInVyaSI6Imh0dHBzOi8vZXVkaXBsby5ldWRpLXdhbGxldC5kZXYvaXNzdWVycy9wbGF5Z3JvdW5kL3N0YXR1cy1tYW5hZ2VtZW50L3N0YXR1cy1saXN0L3BpZCJ9fSwiX3NkIjpbIjY4MmFpZ0l3Sm96ajdjZXI3LUdHM25YQXh4aUNLZmNlRFlzMWtrSTloM3MiLCI2OW1nSzNVZkdzVmphbFllcTdUSnhHTEROUDlKYnZuNEt4R3dHN3FZalNRIiwiTW1Ma1BKaWdlOV9aUk1NOVkyUzg2YzZoRkhxeWJ4Y2FjWUoyRV8wcUhvayIsIldZTERZT0dKRjRFWWJLcDFkZGUxbWdZNmM0SjFBM1ZWYkNpcURVSjVGbDAiLCJaX2ZrZERSMjNJSHZTQXRGVjNwQnh0NDJwV2F4UzVMZ0xjNFRjRHlWYllNIiwiZnhfbXNSZmxxOTk1eWIxQmozRVpCYi1IenhrNlg3dkkzaC1Na0xLX25HZyIsImxIUFZUa3BNWkRWb3QxRTJ6eVowYzU1bEdybWF0b2VGXzg0d2haU0FQU3ciLCJtVFpOUjRfcUFLcHdGSXhkRHFIb1lNRFhPcWF5MXJMSnFNcHlnMGV1X28wIiwibjhBNkZ3V0pxSEtUT1VoUXFMZ0JWUnhBd2U4NUpEWTdhUG1VRmQ4QnlUMCIsInF4Yjk0cEFBVklqc3BoX1JQdF9PblNmcl9VbDFwYXZuQmlBazhLbWNMRGsiLCJyZGo3Z0QzWVpOWk12ejBIa0dkcTdwV19OR2UwOTBOODRycUhZYmdhX1YwIiwidFlJQVdxc01hZWVGc3JDYkNvN3hZSmdxSzdONHBlSEZDRkhmdmQ4XzI4MCJdLCJfc2RfYWxnIjoic2hhLTI1NiJ9.Akjo1M1RD_wnrF9Rv3wWrpCaTL5rnMwt8xOZsFHlVqtPk6XcMOlkYfxaagUnSICYzhiQ4qykgxUFYO_zdxaHBA~WyIxMjg3YmFjZDQ2MWQxMDA0Iiwic3RyZWV0X2FkZHJlc3MiLCJNVVNURVJTVFJBU1NFIDEyMyJd~WyJhNzU1MDg5ZDQ3NWNmODRhIiwibG9jYWxpdHkiLCJCRVJMSU4iXQ~WyI0MTBhNDNmYTk0M2MyYzQyIiwiY291bnRyeSIsIkRFIl0~WyJmZjc5NGZiOThhOGQzYzIwIiwicG9zdGFsX2NvZGUiLCIxMDExNSJd~WyJjYTY2ZjdiYmM3Nzg4NjQ0IiwiaXNzdWluZ19jb3VudHJ5IiwiREUiXQ~WyI1YzRkMjhlM2VkMjVhOGU3IiwiaXNzdWluZ19hdXRob3JpdHkiLCJERSJd~WyJhZjk4Yjk3MGM1MzkyMWQ3Iiwic291cmNlX2RvY3VtZW50X3R5cGUiLCJpZF9jYXJkIl0~WyI1NTkzYjYwZDllY2ZhNWRlIiwiZ2l2ZW5fbmFtZSIsIk1BWCJd~WyI3OTg2NzA0ZmFhOGNiNDFiIiwiZmFtaWx5X25hbWUiLCJNVVNURVJNQU5OIl0~WyI1YjhhMGIyZGM5NWI3NTQzIiwiYmlydGhkYXRlIiwiMTk5MC0wMS0xNSJd~WyIxNTA2YmU3OGEyY2I5YzkyIiwiYWdlX2JpcnRoX3llYXIiLDE5OTBd~WyJkOWU5OTZkYjM3MjUwOWMyIiwiYWdlX2luX3llYXJzIiwzNl0~WyI4N2U5NjY1YmU0MzZkYWM1IiwiYWdlX2VxdWFsX29yX292ZXIiLHsiMTIiOnRydWUsIjE0Ijp0cnVlLCIxNiI6dHJ1ZSwiMTgiOnRydWUsIjIxIjp0cnVlLCI2NSI6ZmFsc2V9XQ~WyI4NTRlZjRlYjFhOWQ0NzgwIiwicGxhY2Vfb2ZfYmlydGgiLHsibG9jYWxpdHkiOiJCRVJMSU4ifV0~WyI4YWYzNjFjYWQ3ZWE5MGM2IiwiYWRkcmVzcyIseyJfc2QiOlsiOF9ORE9rRzRNOEtLVUZGZnZGa2dRTlZFWWZhZi03cGtfUTY1cVZ4QWdLWSIsIlNGSUh2Y2RqYXdYRF94anhfcjI3LUttOXNmZWl4NDllV285RTNWZ3JIaE0iLCJYSm9TR0hmNVB2N29XY3BnLXJnLVYzVl9VZFpQQWFFT1ZQODVNeWJ3VVhjIiwibGJRdDZQN1U5Z3BVUlBRUHlXZFZtZXpfRWJDWW93X3RyRnpIUXUwNTBZOCJdfV0~WyI1MjFlZGY3OGIyYzE5ZjBiIiwibmF0aW9uYWxpdGllcyIsWyJERSJdXQ~"
        )

        val ageEqualOrOverFilteredSdJwt =  sdJwt.filter(
            pathsToInclude = listOf(
                buildJsonArray { add("age_equal_or_over") }
            )
        )
        assertEquals(1, ageEqualOrOverFilteredSdJwt.disclosures.size)
        assertEquals(
            """
                ["87e9665be436dac5","age_equal_or_over",{"12":true,"14":true,"16":true,"18":true,"21":true,"65":false}]
            """.trimIndent(),
            ageEqualOrOverFilteredSdJwt.disclosures[0].fromBase64Url().decodeToString()
        )

        // This should return the disclosure which contains `age_equal_or_over` which unfortunately
        // will leak other ages too...
        val ageEqualOrOver16FilteredSdJwt =  sdJwt.filter(
            pathsToInclude = listOf(
                buildJsonArray { add("age_equal_or_over"); add("16") }
            )
        )
        assertEquals(1, ageEqualOrOver16FilteredSdJwt.disclosures.size)
        assertEquals(
            """
                ["87e9665be436dac5","age_equal_or_over",{"12":true,"14":true,"16":true,"18":true,"21":true,"65":false}]
            """.trimIndent(),
            ageEqualOrOver16FilteredSdJwt.disclosures[0].fromBase64Url().decodeToString()
        )
    }

    @Test
    fun testFilterOnPathsIntoArrayWildcard() = runTest {
        val filteredSdJwt =
            SdJwt.fromCompactSerialization(sdJwtRfcSection51SdJwtCompactSerialization)
                .filter(
                    listOf(
                        JsonArray(listOf(JsonPrimitive("given_name"))),
                        JsonArray(listOf(JsonPrimitive("nationalities"), JsonNull)),
                    )
                )
        assertEquals(
            """
                [
                  [
                    "2GLC42sKQveCfGfryNRN9w",
                    "given_name",
                    "John"
                  ],
                  [
                    "lklxF5jMYlGTPUovMNIvCA",
                    "US"
                  ],
                  [
                    "nPuoQnkRFq3BIeAm7AnXFA",
                    "DE"
                  ]
                ]
            """.trimIndent().trim(),
            prettyPrintDisclosures(filteredSdJwt.disclosures)
        )
        assertEquals(
            """
                {
                  "iss": "https://issuer.example.com",
                  "iat": 1683000000,
                  "exp": 1883000000,
                  "sub": "user_42",
                  "nationalities": [
                    "US",
                    "DE"
                  ],
                  "cnf": {
                    "jwk": {
                      "kty": "EC",
                      "crv": "P-256",
                      "x": "TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc",
                      "y": "ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"
                    }
                  },
                  "given_name": "John"
                }
            """.trimIndent().trim(),
            prettyJson.encodeToString(filteredSdJwt.verify(sdJwtRfcIssuerKey))
        )
    }

    @Test
    fun testFilterArrayDisclosureTopOff() = runTest {
        // In Appendix A.3, "nationalities" is a selectively-disclosable top-level claim ["DE"].
        // Filtering on ["nationalities", null] or ["nationalities", 0] should retain the "nationalities" disclosure.
        val sdJwtA3 = SdJwt.fromCompactSerialization(sdJwtRfcAppendixA3SdJwtCompactSerialization)
        for (path in listOf(
            JsonArray(listOf(JsonPrimitive("nationalities"), JsonNull)),
            JsonArray(listOf(JsonPrimitive("nationalities"), JsonPrimitive(0)))
        )) {
            val filtered = sdJwtA3.filter(listOf(path))
            assertEquals(
                """
                    [
                      [
                        "lklxF5jMYlGTPUovMNIvCA",
                        "nationalities",
                        [
                          "DE"
                        ]
                      ]
                    ]
                """.trimIndent().trim(),
                prettyPrintDisclosures(filtered.disclosures)
            )
        }
    }

    @Test
    fun testPresent() = runTest {
        val issuerKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val kbKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val sdJwt = SdJwt.create(
            issuerKey = AsymmetricKey.anonymous(issuerKey, Algorithm.ESP256),
            kbKey = kbKey.publicKey,
            random = Random(0),
            claims = Json.parseToJsonElement(
                """
                    {
                      "given_name": "Erika",
                      "family_name": "Mustermann",
                      "age_birth_year": 1963,
                      "age_equal_or_over": {
                        "12": true,
                        "14": true,
                        "16": true,
                        "18": true,
                        "21": true,
                        "65": false
                      },
                      "nationalities": [
                        "DE",
                        "US",
                        "DK"
                      ]
                    }                    
                """.trimIndent().trim()
            ).jsonObject,
            nonSdClaims = Json.parseToJsonElement(
                """
                   {
                     "vct": "urn:eudi:pid:de:1",
                     "iss": "https://pid-issuer.bund.de.example"
                   }                    
                """.trimIndent().trim()
            ).jsonObject,
        )

        val nonce = ByteString(Random.nextBytes(16)).toHex()
        val creationTime =
            Instant.fromEpochSeconds(Clock.System.now().toEpochMilliseconds() / 1000L)
        val sdJwtKb = sdJwt
            .filter(
                listOf(
                    JsonArray(listOf(JsonPrimitive("given_name"))),
                    JsonArray(listOf(JsonPrimitive("age_equal_or_over"), JsonPrimitive("18"))),
                    JsonArray(listOf(JsonPrimitive("nationalities"))),
                    JsonArray(listOf(JsonPrimitive("age_birth_year"))),
                )
            )
            .present(
                signingKey = AsymmetricKey.anonymous(kbKey, Algorithm.ESP256),
                nonce = nonce,
                audience = "https://verifier.example.org",
                creationTime = creationTime
            )
        assertEquals(
            """
                {
                  "vct": "urn:eudi:pid:de:1",
                  "iss": "https://pid-issuer.bund.de.example",
                  "cnf": {
                    "jwk": {
                      "crv": "P-256",
                      "kty": "EC",
                      "x": "${(kbKey.publicKey as EcPublicKeyDoubleCoordinate).x.toBase64Url()}",
                      "y": "${(kbKey.publicKey as EcPublicKeyDoubleCoordinate).y.toBase64Url()}"
                    }
                  },
                  "given_name": "Erika",
                  "age_birth_year": 1963,
                  "age_equal_or_over": {
                    "18": true
                  },
                  "nationalities": [
                    "DE",
                    "US",
                    "DK"
                  ]
                }
            """.trimIndent().trim(),
            prettyJson.encodeToString(
                sdJwtKb.verify(
                    issuerKey = issuerKey.publicKey,
                    checkNonce = { nonce_ -> nonce_ == nonce },
                    checkAudience = { audience_ -> audience_ == "https://verifier.example.org" },
                    checkCreationTime = { creationTime_ -> creationTime_ == creationTime }
                ))
        )
    }

    @Test
    fun testPresentRsa() = runTest {
        val issuerKey = Crypto.createRsaPrivateKey(2048)
        val kbKey = Crypto.createRsaPrivateKey(2048)
        val sdJwt = SdJwt.create(
            issuerKey = AsymmetricKey.anonymous(issuerKey, Algorithm.RS256),
            kbKey = kbKey.publicKey,
            random = Random(0),
            claims = Json.parseToJsonElement(
                """
                    {
                      "given_name": "Erika",
                      "family_name": "Mustermann",
                      "age_birth_year": 1963,
                      "age_equal_or_over": {
                        "12": true,
                        "14": true,
                        "16": true,
                        "18": true,
                        "21": true,
                        "65": false
                      },
                      "nationalities": [
                        "DE",
                        "US",
                        "DK"
                      ]
                    }                    
                """.trimIndent().trim()
            ).jsonObject,
            nonSdClaims = Json.parseToJsonElement(
                """
                   {
                     "vct": "urn:eudi:pid:de:1",
                     "iss": "https://pid-issuer.bund.de.example"
                   }                    
                """.trimIndent().trim()
            ).jsonObject,
        )

        assertEquals(kbKey.publicKey, sdJwt.kbKey)
        assertTrue(sdJwt.kbKey is RsaPublicKey)

        val nonce = ByteString(Random.nextBytes(16)).toHex()
        val creationTime =
            Instant.fromEpochSeconds(Clock.System.now().toEpochMilliseconds() / 1000L)
        val sdJwtKb = sdJwt
            .filter(
                listOf(
                    JsonArray(listOf(JsonPrimitive("given_name"))),
                    JsonArray(listOf(JsonPrimitive("age_equal_or_over"), JsonPrimitive("18"))),
                    JsonArray(listOf(JsonPrimitive("nationalities"))),
                    JsonArray(listOf(JsonPrimitive("age_birth_year"))),
                )
            )
            .present(
                signingKey = AsymmetricKey.anonymous(kbKey, Algorithm.RS256),
                nonce = nonce,
                audience = "https://verifier.example.org",
                creationTime = creationTime
            )
        assertEquals(
            """
                {
                  "vct": "urn:eudi:pid:de:1",
                  "iss": "https://pid-issuer.bund.de.example",
                  "cnf": {
                    "jwk": {
                      "e": "${kbKey.publicKey.publicExponent.toBase64Url()}",
                      "kty": "RSA",
                      "n": "${kbKey.publicKey.modulus.toBase64Url()}"
                    }
                  },
                  "given_name": "Erika",
                  "age_birth_year": 1963,
                  "age_equal_or_over": {
                    "18": true
                  },
                  "nationalities": [
                    "DE",
                    "US",
                    "DK"
                  ]
                }
            """.trimIndent().trim(),
            prettyJson.encodeToString(
                sdJwtKb.verify(
                    issuerKey = issuerKey.publicKey,
                    checkNonce = { nonce_ -> nonce_ == nonce },
                    checkAudience = { audience_ -> audience_ == "https://verifier.example.org" },
                    checkCreationTime = { creationTime_ -> creationTime_ == creationTime }
                ))
        )

        // Negative test: wrong issuer key fails verification
        val wrongIssuerKey = Crypto.createRsaPrivateKey(2048)
        assertFailsWith<SignatureVerificationException> {
            sdJwtKb.verify(
                issuerKey = wrongIssuerKey.publicKey,
                checkNonce = { nonce_ -> nonce_ == nonce },
                checkAudience = { audience_ -> audience_ == "https://verifier.example.org" },
                checkCreationTime = { creationTime_ -> creationTime_ == creationTime }
            )
        }
    }

    @Test
    fun testAccessors() = runTest {
        val sdJwt = SdJwt.fromCompactSerialization(sdJwtRfcAppendixA3SdJwtCompactSerialization)
        assertEquals("https://pid-issuer.bund.de.example", sdJwt.issuer)
        assertEquals(null, sdJwt.subject)
        assertEquals("urn:eudi:pid:de:1", sdJwt.credentialType)
        assertEquals(null, sdJwt.validFrom)
        assertEquals(1883000000000L, sdJwt.validUntil!!.toEpochMilliseconds())
        assertEquals(1683000000000L, sdJwt.issuedAt!!.toEpochMilliseconds())
        assertEquals(
            """
                {
                  "crv": "P-256",
                  "kty": "EC",
                  "x": "TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc",
                  "y": "ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"
                }
            """.trimIndent().trim(),
            prettyJson.encodeToString(
                sdJwt.kbKey!!.toJwk()
            )
        )

        val otherSdJwt = SdJwt.fromCompactSerialization(sdJwtRfcSection51SdJwtCompactSerialization)
        assertEquals("user_42", otherSdJwt.subject)
    }

    @Test
    fun testRejectUnreferencedAndDuplicateDisclosures() = runTest {
        val sdJwt = SdJwt.fromCompactSerialization(sdJwtRfcSection51SdJwtCompactSerialization)
        val extraDisclosure = """["2GLC42sKQveCfGfryNRN9w","extra_claim","tampered"]"""
            .encodeToByteString()
            .toBase64Url()
        val withUnreferenced = sdJwt.compactSerialization + extraDisclosure + "~"
        assertFailsWith<IllegalArgumentException> {
            SdJwt.fromCompactSerialization(withUnreferenced).verify(sdJwtRfcIssuerKey)
        }

        val duplicateDisclosure = sdJwt.disclosures.first()
        val withDuplicate = sdJwt.compactSerialization + duplicateDisclosure + "~"
        assertFailsWith<IllegalArgumentException> {
            SdJwt.fromCompactSerialization(withDuplicate)
        }
    }

    @Test
    fun testRejectDisclosureShapeCollisionsAndReservedClaims() = runTest {
        val issuerPrivKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val issuerKey = AsymmetricKey.anonymous(issuerPrivKey, Algorithm.ESP256)
        suspend fun digestOf(disc: String): String =
            Crypto.digest(Algorithm.SHA256, disc.encodeToByteString()).toBase64Url()
        suspend fun signRawSdJwt(payload: JsonObject, disclosures: List<String>): SdJwt {
            val jws = buildJwt(
                type = "dc+sd-jwt",
                key = issuerKey,
                creationTime = Instant.DISTANT_PAST,
            ) {
                payload.forEach { (k, v) -> put(k, v) }
            }
            val sb = StringBuilder(jws).append('~')
            disclosures.forEach { sb.append(it).append('~') }
            return SdJwt.fromCompactSerialization(sb.toString())
        }

        // 1. Two disclosures with the same claim name in the same _sd array must fail
        val disc1 = """["salt_one_1234567890","given_name","Alice"]""".encodeToByteString().toBase64Url()
        val disc2 = """["salt_two_1234567890","given_name","Mallory"]""".encodeToByteString().toBase64Url()
        val disc1Digest = digestOf(disc1)
        val disc2Digest = digestOf(disc2)
        val collidingClaimsSdJwt = signRawSdJwt(
            payload = buildJsonObject {
                put("iss", "https://issuer.example")
                put("_sd_alg", "sha-256")
                putJsonArray("_sd") {
                    add(disc1Digest)
                    add(disc2Digest)
                }
            },
            disclosures = listOf(disc1, disc2),
        )
        assertFailsWith<IllegalArgumentException> {
            collidingClaimsSdJwt.verify(issuerPrivKey.publicKey)
        }

        // 2. 3-element object disclosure referenced inside an array {"...": digest} must fail
        val objDiscInArray = signRawSdJwt(
            payload = buildJsonObject {
                put("iss", "https://issuer.example")
                put("_sd_alg", "sha-256")
                putJsonArray("nationalities") {
                    add(buildJsonObject { put("...", disc1Digest) })
                }
            },
            disclosures = listOf(disc1),
        )
        assertFailsWith<IllegalArgumentException> {
            objDiscInArray.verify(issuerPrivKey.publicKey)
        }

        // 3. 2-element array disclosure referenced inside an object _sd array must fail
        val arrDisc = """["salt_arr_1234567890","US"]""".encodeToByteString().toBase64Url()
        val arrDiscDigest = digestOf(arrDisc)
        val arrDiscInObject = signRawSdJwt(
            payload = buildJsonObject {
                put("iss", "https://issuer.example")
                put("_sd_alg", "sha-256")
                putJsonArray("_sd") {
                    add(arrDiscDigest)
                }
            },
            disclosures = listOf(arrDisc),
        )
        assertFailsWith<IllegalArgumentException> {
            arrDiscInObject.verify(issuerPrivKey.publicKey)
        }

        // 4. Duplicate undisclosed digest in _sd must fail (RFC 9901 Section 7.1 step 2.b)
        val undisclosedDigest = disc1Digest
        val duplicateUndisclosedSdJwt = signRawSdJwt(
            payload = buildJsonObject {
                put("iss", "https://issuer.example")
                put("_sd_alg", "sha-256")
                putJsonArray("_sd") {
                    add(undisclosedDigest)
                    add(undisclosedDigest)
                }
            },
            disclosures = emptyList(),
        )
        assertFailsWith<IllegalArgumentException> {
            duplicateUndisclosedSdJwt.verify(issuerPrivKey.publicKey)
        }

        // 5. Selectively disclosed cnf/exp/iss must fail (RFC 9901 Section 9.7)
        val cnfDisc = """["salt_cnf_1234567890","cnf",{"jwk":{}}]""".encodeToByteString().toBase64Url()
        val cnfDiscDigest = digestOf(cnfDisc)
        val sdCnfSdJwt = signRawSdJwt(
            payload = buildJsonObject {
                put("iss", "https://issuer.example")
                put("_sd_alg", "sha-256")
                putJsonArray("_sd") {
                    add(cnfDiscDigest)
                }
            },
            disclosures = listOf(cnfDisc),
        )
        assertFailsWith<IllegalArgumentException> {
            sdCnfSdJwt.verify(issuerPrivKey.publicKey)
        }
    }

    @Test
    fun testRejectKbJwtWithWrongTypHeader() = runTest {
        val issuerPrivKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val holderPrivKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val now = Clock.System.now()
        val sdJwt = SdJwt.create(
            issuerKey = AsymmetricKey.anonymous(issuerPrivKey, Algorithm.ESP256),
            kbKey = holderPrivKey.publicKey,
            claims = buildJsonObject { put("given_name", "Erika") },
            nonSdClaims = buildJsonObject { put("iss", "https://issuer.example") },
            creationTime = now,
        )
        val sdHash = Crypto.digest(
            Algorithm.SHA256,
            sdJwt.compactSerialization.encodeToByteString()
        ).toBase64Url()
        val wrongTypKbJwt = buildJwt(
            type = "JWT",
            key = AsymmetricKey.anonymous(holderPrivKey, Algorithm.ESP256),
            creationTime = now,
        ) {
            put("nonce", "test-nonce")
            put("aud", "https://verifier.example")
            put("sd_hash", sdHash)
        }
        val sdJwtKb = SdJwtKb.fromCompactSerialization(sdJwt.compactSerialization + wrongTypKbJwt)
        assertFailsWith<IllegalStateException> {
            sdJwtKb.verify(
                issuerKey = issuerPrivKey.publicKey,
                checkNonce = { it == "test-nonce" },
                checkAudience = { it == "https://verifier.example" },
                checkCreationTime = { true },
            )
        }
    }

    @Test
    fun testRejectUnsupportedCritHeaderInIssuerAndKbJwt() = runTest {
        val issuerPrivKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val holderPrivKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val issuerKey = AsymmetricKey.anonymous(issuerPrivKey, Algorithm.ES256)
        val holderKey = AsymmetricKey.anonymous(holderPrivKey, Algorithm.ES256)
        val now = Clock.System.now()
        val nonce = "test-nonce"
        val audience = "https://verifier.example"

        val disclosure = """["salt_crit_1234567890","given_name","Erika"]"""
            .encodeToByteString()
            .toBase64Url()
        val disclosureDigest = Crypto.digest(
            Algorithm.SHA256,
            disclosure.encodeToByteString()
        ).toBase64Url()

        suspend fun buildIssuerSdJwt(includeCrit: Boolean): SdJwt {
            val jws = buildJwt(
                type = "dc+sd-jwt",
                key = issuerKey,
                header = {
                    if (includeCrit) {
                        putJsonArray("crit") { add("urn:example:never-understood") }
                    }
                    put("urn:example:never-understood", true)
                },
                creationTime = now,
            ) {
                put("iss", "https://issuer.example")
                put("_sd_alg", "sha-256")
                putJsonArray("_sd") { add(disclosureDigest) }
                put("cnf", buildJsonObject { put("jwk", holderPrivKey.publicKey.toJwk()) })
            }
            return SdJwt.fromCompactSerialization("$jws~$disclosure~")
        }

        suspend fun buildKbPresentation(sdJwt: SdJwt, includeCritInKb: Boolean): SdJwtKb {
            val sdHash = Crypto.digest(
                Algorithm.SHA256,
                sdJwt.compactSerialization.encodeToByteString()
            ).toBase64Url()
            val kbJwt = buildJwt(
                type = "kb+jwt",
                key = holderKey,
                header = {
                    if (includeCritInKb) {
                        putJsonArray("crit") { add("urn:example:never-understood") }
                    }
                    put("urn:example:never-understood", true)
                },
                creationTime = now,
            ) {
                put("nonce", nonce)
                put("aud", audience)
                put("sd_hash", sdHash)
            }
            return SdJwtKb.fromCompactSerialization(sdJwt.compactSerialization + kbJwt)
        }

        // Control ("repaired"): same extension header present without `crit` is accepted
        val controlSdJwt = buildIssuerSdJwt(includeCrit = false)
        val controlKb = buildKbPresentation(controlSdJwt, includeCritInKb = false)
        val processed = controlKb.verify(
            issuerKey = issuerPrivKey.publicKey,
            checkNonce = { it == nonce },
            checkAudience = { it == audience },
            checkCreationTime = { true },
        )
        assertEquals("Erika", processed["given_name"]!!.jsonPrimitive.content)

        // Case 1 (`issuer-crit`): unsupported `crit` in issuer-signed JWT must be rejected
        val issuerCritSdJwt = buildIssuerSdJwt(includeCrit = true)
        assertFailsWith<SignatureVerificationException> {
            issuerCritSdJwt.verify(issuerPrivKey.publicKey)
        }
        assertFailsWith<IllegalArgumentException> {
            issuerCritSdJwt.parseUnverifiedClaims()
        }
        val issuerCritKb = buildKbPresentation(issuerCritSdJwt, includeCritInKb = false)
        assertFailsWith<SignatureVerificationException> {
            issuerCritKb.verify(
                issuerKey = issuerPrivKey.publicKey,
                checkNonce = { it == nonce },
                checkAudience = { it == audience },
                checkCreationTime = { true },
            )
        }

        // Case 2 (`kb-crit`): unsupported `crit` in Key Binding JWT must be rejected
        val kbCritPresentation = buildKbPresentation(controlSdJwt, includeCritInKb = true)
        assertFailsWith<SignatureVerificationException> {
            kbCritPresentation.verify(
                issuerKey = issuerPrivKey.publicKey,
                checkNonce = { it == nonce },
                checkAudience = { it == audience },
                checkCreationTime = { true },
            )
        }
    }

    private suspend fun signRawEs256Jws(
        privKey: EcPrivateKey,
        headerJson: String,
        bodyJson: String,
    ): String {
        val headerB64 = headerJson.encodeToByteString().toBase64Url()
        val bodyB64 = bodyJson.encodeToByteString().toBase64Url()
        val sig = Crypto.sign(
            key = privKey,
            signatureAlgorithm = Algorithm.ES256,
            message = "$headerB64.$bodyB64".encodeToByteString(),
        )
        return "$headerB64.$bodyB64.${sig.toCoseEncoded().toBase64Url()}"
    }

    private fun nestedObjectJsonString(depth: Int, leaf: String = "\"ok\""): String {
        val sb = StringBuilder()
        repeat(depth) { sb.append("{\"a\":") }
        sb.append(leaf)
        repeat(depth) { sb.append('}') }
        return sb.toString()
    }

    private fun nestedArrayJsonString(depth: Int, leaf: String = "\"ok\""): String {
        val sb = StringBuilder()
        repeat(depth) { sb.append('[') }
        sb.append(leaf)
        repeat(depth) { sb.append(']') }
        return sb.toString()
    }

    private fun buildDeepJsonObject(depth: Int): JsonObject {
        var current: JsonObject = buildJsonObject { put("leaf", "ok") }
        repeat(depth - 1) {
            val child = current
            current = buildJsonObject { put("a", child) }
        }
        return current
    }

    private suspend fun buildChainedObjectDisclosures(chainLength: Int): Pair<List<String>, String> {
        val leafSalt = ByteString(Crypto.secureRandom.nextBytes(16)).toBase64Url()
        val leafDisc = """["$leafSalt","leaf","ok"]""".encodeToByteString().toBase64Url()
        val disclosures = mutableListOf(leafDisc)
        var prevDigest = Crypto.digest(Algorithm.SHA256, leafDisc.encodeToByteString()).toBase64Url()
        for (i in 1 until chainLength) {
            val salt = ByteString(Crypto.secureRandom.nextBytes(16)).toBase64Url()
            val disc = """["$salt","k$i",{"_sd":["$prevDigest"]}]"""
                .encodeToByteString()
                .toBase64Url()
            disclosures.add(disc)
            prevDigest = Crypto.digest(Algorithm.SHA256, disc.encodeToByteString()).toBase64Url()
        }
        return Pair(disclosures, prevDigest)
    }

    private suspend fun buildChainedArrayDisclosures(chainLength: Int): Pair<List<String>, String> {
        val leafSalt = ByteString(Crypto.secureRandom.nextBytes(16)).toBase64Url()
        val leafDisc = """["$leafSalt","ok"]""".encodeToByteString().toBase64Url()
        val disclosures = mutableListOf(leafDisc)
        var prevDigest = Crypto.digest(Algorithm.SHA256, leafDisc.encodeToByteString()).toBase64Url()
        for (i in 1 until chainLength) {
            val salt = ByteString(Crypto.secureRandom.nextBytes(16)).toBase64Url()
            val disc = """["$salt",[{"...":"$prevDigest"}]]"""
                .encodeToByteString()
                .toBase64Url()
            disclosures.add(disc)
            prevDigest = Crypto.digest(Algorithm.SHA256, disc.encodeToByteString()).toBase64Url()
        }
        return Pair(disclosures, prevDigest)
    }

    @Test
    fun testShallowNestingAndChainedDisclosuresPositiveControl() = runTest {
        val now = Clock.System.now()
        val issuerPrivKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val holderPrivKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val delegatePrivKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val issuerCert = X509Cert.Builder(
            publicKey = issuerPrivKey.publicKey,
            signingKey = AsymmetricKey.anonymous(issuerPrivKey, Algorithm.ES256),
            serialNumber = ASN1Integer(1L),
            subject = X500Name.fromName("CN=Shallow Issuer"),
            issuer = X500Name.fromName("CN=Shallow Issuer"),
            validFrom = now - 1.days,
            validUntil = now + 30.days,
        ).setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE)).build()
        val issuerKey = AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(issuerCert)),
            privateKey = issuerPrivKey,
        )

        val (objDiscs, rootObjDigest) = buildChainedObjectDisclosures(chainLength = 5)
        val (arrDiscs, rootArrDigest) = buildChainedArrayDisclosures(chainLength = 5)
        val allDiscs = objDiscs + arrDiscs

        val jws = buildJwt(
            type = "dc+sd-jwt",
            key = issuerKey,
            creationTime = now,
            expiresIn = 10.days,
        ) {
            put("iss", "https://issuer.example")
            put("vct", "urn:example:vct")
            put("_sd_alg", "sha-256")
            putJsonArray("_sd") { add(rootObjDigest) }
            putJsonArray("arr") { add(buildJsonObject { put("...", rootArrDigest) }) }
            put("nested", buildDeepJsonObject(5))
            put("cnf", buildJsonObject { put("jwk", holderPrivKey.publicKey.toJwk()) })
        }
        val compact = "$jws~${allDiscs.joinToString("~")}~"

        val sdJwt = SdJwt.fromCompactSerialization(compact)
        assertTrue(sdJwt.verify(issuerPrivKey.publicKey).containsKey("k4"))
        assertEquals(allDiscs.size, sdJwt.filter { _, _ -> true }.disclosures.size)
        val valResult = sdJwt.validate(now = now)
        assertFalse(valResult.hasErrors, "Unexpected validation errors: ${valResult.errors}")
        val vcValResult = sdJwt.validateVc(expectedVct = "urn:example:vct", now = now)
        assertFalse(vcValResult.hasErrors, "Unexpected VC validation errors: ${vcValResult.errors}")
        assertTrue(SdJwt.resolveDisclosures(sdJwt.jwtBody, sdJwt.disclosures).containsKey("k4"))

        val kb = sdJwt.present(
            signingKey = AsymmetricKey.anonymous(holderPrivKey, Algorithm.ES256),
            nonce = "shallow-nonce",
            audience = "https://verifier.example",
            creationTime = now,
        )
        assertTrue(
            kb.verify(
                issuerKey = issuerPrivKey.publicKey,
                checkNonce = { it == "shallow-nonce" },
                checkAudience = { it == "https://verifier.example" },
                checkCreationTime = { true },
            ).containsKey("k4")
        )

        val delegated = sdJwt.delegate(
            signingKey = AsymmetricKey.anonymous(holderPrivKey, Algorithm.ES256),
            nonce = "del-nonce",
            audience = "https://agent.example",
            delegatePayloads = listOf(
                DelegatePayload.Clear(
                    buildJsonObject {
                        put("scope", "read")
                        put("cnf", buildJsonObject { put("jwk", delegatePrivKey.publicKey.toJwk()) })
                    }
                )
            ),
            creationTime = now,
        ).present(
            signingKey = AsymmetricKey.anonymous(delegatePrivKey, Algorithm.ES256),
            nonce = "final-nonce",
            audience = "https://merchant.example",
            creationTime = now,
        )
        assertTrue(
            delegated.verify(
                issuerKey = issuerPrivKey.publicKey,
                checkNonce = { it == "final-nonce" },
                checkAudience = { it == "https://merchant.example" },
                checkCreationTime = { true },
            ).rootPayload.containsKey("k4")
        )
    }

    @Test
    fun testDeepJsonAndChainedDisclosuresRejected() = runTest {
        val now = Clock.System.now()
        val issuerPrivKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val holderPrivKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val issuerKey = AsymmetricKey.anonymous(issuerPrivKey, Algorithm.ES256)
        val issuerCert = X509Cert.Builder(
            publicKey = issuerPrivKey.publicKey,
            signingKey = issuerKey,
            serialNumber = ASN1Integer(2L),
            subject = X500Name.fromName("CN=Test Issuer"),
            issuer = X500Name.fromName("CN=Test Issuer"),
            validFrom = now - 1.days,
            validUntil = now + 30.days,
        ).setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE)).build()
        val x5cJson = X509CertChain(listOf(issuerCert)).toX5c(excludeRoot = false).toString()

        val validIssuerHeader = """{"alg":"ES256","typ":"dc+sd-jwt","x5c":$x5cJson}"""
        val validIssuerBody = """{"iss":"https://issuer.example","vct":"urn:example:vct"}"""
        val validKbHeader = """{"alg":"ES256","typ":"kb+jwt"}"""

        // 1. Deep JSON objects & arrays (101 and 4,000 levels) in header, payload, disclosures, and KB-JWT
        for (depth in listOf(DEFAULT_MAX_JSON_DEPTH + 1, 4_000)) {
            val deepObj = nestedObjectJsonString(depth)
            val deepArr = nestedArrayJsonString(depth)

            for (deepExpr in listOf(deepObj, deepArr)) {
                // Deep payload
                val deepPayloadJws = signRawEs256Jws(
                    issuerPrivKey,
                    validIssuerHeader,
                    """{"iss":"https://issuer.example","d":$deepExpr}""",
                )
                assertFailsWith<IllegalArgumentException> {
                    SdJwt.fromCompactSerialization("$deepPayloadJws~")
                }
                assertTrue(SdJwt.validate("$deepPayloadJws~").hasErrors)

                // Deep header (eager rejection in fromCompactSerialization)
                val deepHeaderJws = signRawEs256Jws(
                    issuerPrivKey,
                    """{"alg":"ES256","typ":"dc+sd-jwt","d":$deepExpr}""",
                    validIssuerBody,
                )
                assertFailsWith<IllegalArgumentException> {
                    SdJwt.fromCompactSerialization("$deepHeaderJws~")
                }
                assertTrue(SdJwt.validate("$deepHeaderJws~").hasErrors)

                // Deep disclosure value
                val deepDisc = """["salt_deep_1234567890","claim",$deepExpr]"""
                    .encodeToByteString()
                    .toBase64Url()
                val deepDiscDigest = Crypto.digest(Algorithm.SHA256, deepDisc.encodeToByteString()).toBase64Url()
                val sdJwtWithDeepDisc = SdJwt.fromCompactSerialization(
                    signRawEs256Jws(
                        issuerPrivKey,
                        validIssuerHeader,
                        """{"iss":"https://issuer.example","vct":"urn:example:vct","_sd_alg":"sha-256","_sd":["$deepDiscDigest"]}""",
                    ) + "~$deepDisc~"
                )
                assertFailsWith<IllegalArgumentException> {
                    sdJwtWithDeepDisc.verify(issuerPrivKey.publicKey)
                }
                assertFailsWith<IllegalArgumentException> {
                    sdJwtWithDeepDisc.filter { _, _ -> true }
                }
                assertFailsWith<IllegalArgumentException> {
                    SdJwt.resolveDisclosures(sdJwtWithDeepDisc.jwtBody, sdJwtWithDeepDisc.disclosures)
                }
                assertTrue(sdJwtWithDeepDisc.validate().hasErrors)

                // Deep KB-JWT header and body (eager rejection in SdJwtKb.fromCompactSerialization)
                val baseSdJwt = SdJwt.create(
                    issuerKey = issuerKey,
                    kbKey = holderPrivKey.publicKey,
                    claims = buildJsonObject { put("given_name", "Erika") },
                    nonSdClaims = buildJsonObject { put("iss", "https://issuer.example") },
                    creationTime = now,
                )
                val sdHash = Crypto.digest(
                    Algorithm.SHA256,
                    baseSdJwt.compactSerialization.encodeToByteString(),
                ).toBase64Url()
                val deepKbHeaderJws = signRawEs256Jws(
                    holderPrivKey,
                    """{"alg":"ES256","typ":"kb+jwt","d":$deepExpr}""",
                    """{"nonce":"n","aud":"a","sd_hash":"$sdHash"}""",
                )
                assertFailsWith<IllegalArgumentException> {
                    SdJwtKb.fromCompactSerialization(baseSdJwt.compactSerialization + deepKbHeaderJws)
                }

                val deepKbBodyJws = signRawEs256Jws(
                    holderPrivKey,
                    validKbHeader,
                    """{"nonce":"n","aud":"a","sd_hash":"$sdHash","d":$deepExpr}""",
                )
                assertFailsWith<IllegalArgumentException> {
                    SdJwtKb.fromCompactSerialization(baseSdJwt.compactSerialization + deepKbBodyJws)
                }
            }
        }

        // 2. Chained shallow disclosures exceeding DEFAULT_MAX_JSON_DEPTH (120 levels of depth-3)
        val certifiedIssuer = AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(issuerCert)),
            privateKey = issuerPrivKey,
        )
        val (objDiscs, rootObjDigest) = buildChainedObjectDisclosures(120)
        val chainedObjJws = buildJwt(
            type = "dc+sd-jwt",
            key = certifiedIssuer,
            creationTime = now,
            expiresIn = 10.days,
        ) {
            put("iss", "https://issuer.example")
            put("vct", "urn:example:vct")
            put("_sd_alg", "sha-256")
            putJsonArray("_sd") { add(rootObjDigest) }
        }
        val chainedObjSdJwt = SdJwt.fromCompactSerialization("$chainedObjJws~${objDiscs.joinToString("~")}~")
        assertFailsWith<IllegalArgumentException> { chainedObjSdJwt.verify(issuerPrivKey.publicKey) }
        assertFailsWith<IllegalArgumentException> { chainedObjSdJwt.filter { _, _ -> true } }
        assertFailsWith<IllegalArgumentException> {
            SdJwt.resolveDisclosures(chainedObjSdJwt.jwtBody, chainedObjSdJwt.disclosures)
        }
        val objVal = chainedObjSdJwt.validate(now = now)
        assertTrue(objVal.hasErrors)
        assertEquals(1, objVal.errors.count { it.message.contains("Maximum SD-JWT nesting depth") })
        val objVcVal = chainedObjSdJwt.validateVc(expectedVct = "urn:example:vct", now = now)
        assertTrue(objVcVal.hasErrors)
        assertEquals(1, objVcVal.errors.count { it.message.contains("Maximum SD-JWT nesting depth") })

        val (arrDiscs, rootArrDigest) = buildChainedArrayDisclosures(120)
        val chainedArrJws = buildJwt(
            type = "dc+sd-jwt",
            key = certifiedIssuer,
            creationTime = now,
            expiresIn = 10.days,
        ) {
            put("iss", "https://issuer.example")
            put("vct", "urn:example:vct")
            put("_sd_alg", "sha-256")
            putJsonArray("arr") { add(buildJsonObject { put("...", rootArrDigest) }) }
        }
        val chainedArrSdJwt = SdJwt.fromCompactSerialization("$chainedArrJws~${arrDiscs.joinToString("~")}~")
        assertFailsWith<IllegalArgumentException> { chainedArrSdJwt.verify(issuerPrivKey.publicKey) }
        assertFailsWith<IllegalArgumentException> { chainedArrSdJwt.filter { _, _ -> true } }
        assertFailsWith<IllegalArgumentException> {
            SdJwt.resolveDisclosures(chainedArrSdJwt.jwtBody, chainedArrSdJwt.disclosures)
        }
        val arrVal = chainedArrSdJwt.validate(now = now)
        assertTrue(arrVal.hasErrors)
        assertEquals(1, arrVal.errors.count { it.message.contains("Maximum SD-JWT nesting depth") })
        val arrVcVal = chainedArrSdJwt.validateVc(expectedVct = "urn:example:vct", now = now)
        assertTrue(arrVcVal.hasErrors)
        assertEquals(1, arrVcVal.errors.count { it.message.contains("Maximum SD-JWT nesting depth") })

        // 3. Programmatically constructed 120-deep JsonObject rejected in resolveDisclosures / create / createFromMetadata
        val deepProgrammaticObj = buildDeepJsonObject(120)
        assertFailsWith<IllegalArgumentException> {
            SdJwt.resolveDisclosures(deepProgrammaticObj, emptyList())
        }
        assertFailsWith<IllegalArgumentException> {
            SdJwt.create(
                issuerKey = issuerKey,
                kbKey = null,
                claims = deepProgrammaticObj,
                nonSdClaims = buildJsonObject { put("iss", "https://issuer.example") },
            )
        }
        val deepWithIss = buildJsonObject {
            put("iss", "https://issuer.example")
            put("a", deepProgrammaticObj)
        }
        assertFailsWith<IllegalArgumentException> {
            SdJwt.createFromMetadata(
                issuerKey = issuerKey,
                kbKey = null,
                claims = deepWithIss,
            )
        }

        // 4. DelegatedSdJwt.fromCompactSerialization() and verify() reject deep hop payload and chained disclosures
        val rootDelegable = SdJwt.create(
            issuerKey = issuerKey,
            kbKey = holderPrivKey.publicKey,
            claims = buildJsonObject { put("given_name", "Erika") },
            nonSdClaims = buildJsonObject { put("iss", "https://issuer.example") },
            creationTime = now,
        )
        val rootSdHash = Crypto.digest(
            Algorithm.SHA256,
            rootDelegable.compactSerialization.encodeToByteString(),
        ).toBase64Url()
        val deepHopJws = signRawEs256Jws(
            holderPrivKey,
            """{"alg":"ES256","typ":"kb+sd-jwt"}""",
            """{"nonce":"n","aud":"a","sd_hash":"$rootSdHash","iat":${now.epochSeconds},"delegate_payload":[${nestedArrayJsonString(150)}]}""",
        )
        assertFailsWith<IllegalArgumentException> {
            DelegatedSdJwt.fromCompactSerialization("${rootDelegable.compactSerialization}~$deepHopJws~")
        }

        val (hopDiscs, hopRootDigest) = buildChainedObjectDisclosures(120)
        val chainedHopJws = buildJwt(
            type = "kb+sd-jwt",
            key = AsymmetricKey.anonymous(holderPrivKey, Algorithm.ES256),
            creationTime = now,
        ) {
            put("nonce", "n")
            put("aud", "a")
            put("sd_hash", rootSdHash)
            put("_sd_alg", "sha-256")
            putJsonArray("_sd") { add(hopRootDigest) }
            putJsonArray("delegate_payload") { add(buildJsonObject { put("scope", "read") }) }
        }
        val chainedHopDelegated = DelegatedSdJwt.fromCompactSerialization(
            "${rootDelegable.compactSerialization}~$chainedHopJws~${hopDiscs.joinToString("~")}~"
        )
        assertFailsWith<IllegalArgumentException> {
            chainedHopDelegated.verify(
                issuerKey = issuerPrivKey.publicKey,
                checkNonce = { it == "n" },
                checkAudience = { it == "a" },
                checkCreationTime = { true },
            )
        }

        // 5. JsonWebSignature, JsonWebEncryption, and validateJwt reject deep JSON arrays
        val deepArr200 = nestedArrayJsonString(200)
        val deepHeaderJws = signRawEs256Jws(
            issuerPrivKey,
            """{"alg":"ES256","typ":"JWT","d":$deepArr200}""",
            """{"iss":"https://issuer.example"}""",
        )
        val deepBodyJws = signRawEs256Jws(
            issuerPrivKey,
            """{"alg":"ES256","typ":"JWT"}""",
            """{"iss":"https://issuer.example","d":$deepArr200}""",
        )
        assertFailsWith<IllegalArgumentException> {
            JsonWebSignature.verify(deepHeaderJws, issuerPrivKey.publicKey)
        }
        assertFailsWith<IllegalArgumentException> {
            JsonWebSignature.getInfo(deepHeaderJws)
        }
        assertFailsWith<IllegalArgumentException> {
            JsonWebSignature.getInfo(deepBodyJws)
        }
        assertFailsWith<IllegalArgumentException> {
            validateJwt(deepHeaderJws, "deep-header", issuerPrivKey.publicKey, atTime = now)
        }
        assertFailsWith<IllegalArgumentException> {
            validateJwt(deepBodyJws, "deep-body", issuerPrivKey.publicKey, atTime = now)
        }

        val senderEph = Crypto.createEcPrivateKey(EcCurve.P256)
        val deepJweHeaderB64 = """{"alg":"ECDH-ES","enc":"A128GCM","epk":${senderEph.publicKey.toJwk()},"d":$deepArr200}"""
            .encodeToByteString()
            .toBase64Url()
        val fakeIv = ByteString(ByteArray(12)).toBase64Url()
        val fakeCt = ByteString(1).toBase64Url()
        val fakeTag = ByteString(ByteArray(16)).toBase64Url()
        val recipientAnon = AsymmetricKey.anonymous(
            privateKey = holderPrivKey,
            algorithm = holderPrivKey.curve.defaultKeyAgreementAlgorithm,
        )
        assertFailsWith<IllegalArgumentException> {
            JsonWebEncryption.decrypt(
                encryptedJwt = "$deepJweHeaderB64..$fakeIv.$fakeCt.$fakeTag",
                recipientKey = recipientAnon,
            )
        }
        var deepArray200Elem: JsonElement = JsonPrimitive("leaf")
        repeat(200) {
            val child = deepArray200Elem
            deepArray200Elem = buildJsonArray { add(child) }
        }
        val jweWithDeepPlaintext = JsonWebEncryption.encrypt(
            claimsSet = buildJsonObject { put("d", deepArray200Elem) },
            recipientPublicKey = holderPrivKey.publicKey,
            encAlg = Algorithm.A128GCM,
            apu = ByteString(1, 2, 3),
            apv = ByteString(4, 5, 6),
        )
        assertFailsWith<IllegalArgumentException> {
            JsonWebEncryption.decrypt(jweWithDeepPlaintext, recipientAnon)
        }
    }

    private fun pathOf(vararg parts: Any?): JsonArray = buildJsonArray {
        for (part in parts) {
            when (part) {
                null -> add(JsonNull)
                is String -> add(JsonPrimitive(part))
                is Int -> add(JsonPrimitive(part))
                else -> error("Unsupported path component: $part")
            }
        }
    }

    private fun List<SdJwtRevealedClaim>.byPathMap(): Map<JsonArray, Pair<JsonElement, Boolean>> =
        associate { it.path to (it.value to it.fromDisclosure) }

    /**
     * Verifies [SdJwt.filterWithRevealedClaims] on flat parent object disclosures (`address` and
     * `age_equal_or_over`) versus recursive disclosures.
     *
     * Under flat disclosures, requesting a leaf path (`["address", "country"]` or
     * `["age_equal_or_over", "18"]`) retains the parent disclosure so all plain siblings are
     * revealed alongside `fromDisclosure = false` issuer JWT claims (`iss`, `vct`). Note that
     * the predicate overload receives disclosure paths (so a flat `age_equal_or_over` disclosure
     * matches at `["age_equal_or_over"]`, producing the exact same revealed claim set). Under the
     * recursive positive control, only the requested leaf disclosure is revealed.
     */
    @Test
    fun filterWithRevealedClaims_flatAndRecursiveLayouts() = runTest {
        val issuerKey = AsymmetricKey.anonymous(Crypto.createEcPrivateKey(EcCurve.P256), Algorithm.ESP256)

        // 1. Flat parent object disclosure (`address` + #1742 `age_equal_or_over`).
        val flatSdJwt = SdJwt.createFromMetadata(
            issuerKey = issuerKey,
            kbKey = null,
            random = Random(1),
            claims = buildJsonObject {
                put("iss", "https://issuer.example")
                put("vct", "urn:eudi:pid:1")
                put("given_name", "Erika")
                putJsonObject("address") {
                    put("street_address", "Heidestraße 17")
                    put("locality", "Berlin")
                    put("country", "DE")
                }
                putJsonObject("age_equal_or_over") {
                    put("18", true)
                    put("21", true)
                    put("65", false)
                }
                put(
                    "_sd",
                    DisclosureMetadata(
                        claimNames = listOf("given_name", "address", "age_equal_or_over")
                    ).toJsonObject(),
                )
            },
        )

        val addressFilter = flatSdJwt.filterWithRevealedClaims(listOf(pathOf("address", "country")))
        val addressMap = addressFilter.revealedClaims.byPathMap()
        assertEquals(JsonPrimitive("https://issuer.example") to false, addressMap[pathOf("iss")])
        assertEquals(JsonPrimitive("urn:eudi:pid:1") to false, addressMap[pathOf("vct")])
        assertEquals(JsonPrimitive("Heidestraße 17") to true, addressMap[pathOf("address", "street_address")])
        assertEquals(JsonPrimitive("Berlin") to true, addressMap[pathOf("address", "locality")])
        assertEquals(JsonPrimitive("DE") to true, addressMap[pathOf("address", "country")])
        assertFalse(addressMap.containsKey(pathOf("given_name")))
        assertFalse(addressMap.keys.any { (it[0] as? JsonPrimitive)?.content == "age_equal_or_over" })
        assertEquals(addressFilter.revealedClaims, addressFilter.sdJwt.getRevealedClaims())

        // Also test #1742 age_equal_or_over with both paths and predicate filterWithRevealedClaims overloads.
        val ageFilterByPaths = flatSdJwt.filterWithRevealedClaims(listOf(pathOf("age_equal_or_over", "18")))
        val ageFilterByPredicate = flatSdJwt.filterWithRevealedClaims { path, _ ->
            path == pathOf("age_equal_or_over")
        }
        assertEquals(ageFilterByPaths.revealedClaims, ageFilterByPredicate.revealedClaims)
        val ageMap = ageFilterByPredicate.revealedClaims.byPathMap()
        assertEquals(JsonPrimitive(true) to true, ageMap[pathOf("age_equal_or_over", "18")])
        assertEquals(JsonPrimitive(true) to true, ageMap[pathOf("age_equal_or_over", "21")])
        assertEquals(JsonPrimitive(false) to true, ageMap[pathOf("age_equal_or_over", "65")])
        assertFalse(ageMap.containsKey(pathOf("address", "country")))

        // 2. Recursive layout positive control: requesting address.country reveals only address.country.
        val recursiveSdJwt = SdJwt.create(
            issuerKey = issuerKey,
            kbKey = null,
            random = Random(2),
            claims = buildJsonObject {
                putJsonObject("address") {
                    put("street_address", "Heidestraße 17")
                    put("locality", "Berlin")
                    put("country", "DE")
                }
                putJsonObject("age_equal_or_over") {
                    put("18", true)
                    put("21", true)
                    put("65", false)
                }
            },
            nonSdClaims = buildJsonObject {
                put("iss", "https://issuer.example")
                put("vct", "urn:eudi:pid:1")
            },
        )
        val recursiveResult = recursiveSdJwt.filterWithRevealedClaims(listOf(pathOf("address", "country")))
        val recursiveDisclosedPaths = recursiveResult.revealedClaims
            .filter { it.fromDisclosure }
            .map { it.path }
        assertEquals(listOf(pathOf("address", "country")), recursiveDisclosedPaths)
        assertEquals(
            listOf(pathOf("iss"), pathOf("vct")),
            recursiveResult.revealedClaims.filter { !it.fromDisclosure }.map { it.path },
        )
    }

    /**
     * Verifies [SdJwt.getRevealedClaims] on structured, empty-container, hybrid, and deep flat
     * SD-JWT layouts:
     * - Structured wrappers (`address` holding only withheld child `_sd` digests) must not emit
     *   a bogus `{}` claim, whereas genuinely empty disclosed `{}` / `[]` values are reported.
     * - Plain user claims in `jwtBody` appear with `fromDisclosure = false`.
     * - Hybrid parent disclosures release plain siblings (`country`) alongside requested nested
     *   disclosures (`street_address`) while keeping withheld `_sd` siblings (`locality`) hidden.
     * - Deeply nested flat objects (depth >= 3 inside one disclosure) enumerate every leaf.
     */
    @Test
    fun getRevealedClaims_structuredEmptyHybridAndNestedLayouts() = runTest {
        val issuerKey = AsymmetricKey.anonymous(Crypto.createEcPrivateKey(EcCurve.P256), Algorithm.ESP256)

        // 3. Structured layout (clear wrapper object with child _sd digests) + non-SD clear user claim
        //    + genuinely empty {} and [] leaf values.
        val structuredSdJwt = SdJwt.createFromMetadata(
            issuerKey = issuerKey,
            kbKey = null,
            random = Random(3),
            claims = buildJsonObject {
                put("iss", "https://issuer.example")
                put("given_name", "Erika")
                put("clear_user_claim", "plain-top-level")
                putJsonObject("empty_obj") {}
                putJsonArray("empty_arr") {}
                putJsonObject("address") {
                    put("country", "DE")
                    put("locality", "Berlin")
                    put("_sd", DisclosureMetadata.All.toJsonObject())
                }
                put(
                    "_sd",
                    DisclosureMetadata(
                        claimNames = listOf("given_name", "empty_obj", "empty_arr")
                    ).toJsonObject(),
                )
            },
        )
        val structuredOnlyGivenName = structuredSdJwt.filterWithRevealedClaims(listOf(pathOf("given_name")))
        val structuredMap = structuredOnlyGivenName.revealedClaims.byPathMap()
        assertEquals(JsonPrimitive("https://issuer.example") to false, structuredMap[pathOf("iss")])
        assertEquals(JsonPrimitive("plain-top-level") to false, structuredMap[pathOf("clear_user_claim")])
        assertEquals(JsonPrimitive("Erika") to true, structuredMap[pathOf("given_name")])
        // Structured wrapper `address` has only undisclosed child digests -> must NOT emit empty object.
        assertFalse(structuredMap.containsKey(pathOf("address")))
        assertFalse(structuredMap.containsKey(pathOf("address", "country")))

        // Requesting genuinely empty containers emits `{}` and `[]` as leaf revealed claims.
        val emptyLeaves = structuredSdJwt.filterWithRevealedClaims(
            listOf(pathOf("empty_obj"), pathOf("empty_arr"))
        )
        val emptyMap = emptyLeaves.revealedClaims.byPathMap()
        assertEquals(JsonObject(emptyMap()) to true, emptyMap[pathOf("empty_obj")])
        assertEquals(JsonArray(emptyList()) to true, emptyMap[pathOf("empty_arr")])

        // 4. Hybrid parent disclosure: `address` disclosure holds plain `country` + nested _sd children.
        val hybridSdJwt = SdJwt.createFromMetadata(
            issuerKey = issuerKey,
            kbKey = null,
            random = Random(4),
            claims = buildJsonObject {
                put("iss", "https://issuer.example")
                putJsonObject("address") {
                    put("country", "DE")
                    put("street_address", "Heidestraße 17")
                    put("locality", "Berlin")
                    put(
                        "_sd",
                        DisclosureMetadata(claimNames = listOf("street_address", "locality")).toJsonObject(),
                    )
                }
                put("_sd", DisclosureMetadata(claimNames = listOf("address")).toJsonObject())
            },
        )
        val hybridResult = hybridSdJwt.filterWithRevealedClaims(listOf(pathOf("address", "street_address")))
        val hybridDisclosed = hybridResult.revealedClaims.filter { it.fromDisclosure }.byPathMap()
        assertEquals(
            setOf(pathOf("address", "street_address"), pathOf("address", "country")),
            hybridDisclosed.keys,
        )
        assertFalse(hybridDisclosed.containsKey(pathOf("address", "locality")))

        // 5. Multi-level nested flat object disclosure (depth >= 3 inside a single flat disclosure).
        val nestedFlatSdJwt = SdJwt.createFromMetadata(
            issuerKey = issuerKey,
            kbKey = null,
            random = Random(5),
            claims = buildJsonObject {
                put("iss", "https://issuer.example")
                putJsonObject("address") {
                    put("country", "DE")
                    putJsonObject("geo") {
                        put("datum", "WGS84")
                        putJsonObject("coordinates") {
                            put("lat", 52.52)
                            put("lon", 13.405)
                        }
                    }
                }
                put("_sd", DisclosureMetadata(claimNames = listOf("address")).toJsonObject())
            },
        )
        val nestedFlatResult = nestedFlatSdJwt.filterWithRevealedClaims(
            listOf(pathOf("address", "geo", "coordinates", "lat"))
        )
        val nestedDisclosed = nestedFlatResult.revealedClaims.filter { it.fromDisclosure }.byPathMap()
        assertEquals(
            setOf(
                pathOf("address", "country"),
                pathOf("address", "geo", "datum"),
                pathOf("address", "geo", "coordinates", "lat"),
                pathOf("address", "geo", "coordinates", "lon"),
            ),
            nestedDisclosed.keys,
        )
    }

    /**
     * Verifies array handling, wildcard paths, [SdJwt.requestedPathCovers], and string-vs-integer
     * path component disambiguation:
     * - Flat array disclosures release every element even when only index `0` is requested.
     * - Selectively disclosable arrays preserve pre-redaction indices (`1`) when index `0` is
     *   withheld, and mixed arrays report clear plain elements (`fromDisclosure = false`).
     * - Arrays of flat objects queried with `null` wildcard reveal unrequested object siblings.
     * - Whole-object (`["address"]`) and whole-array (`["nationalities", null]`) requests cover
     *   all descendant leaves via [SdJwt.requestedPathCovers], while empty request paths never do.
     * - String key `"0"` and integer index `0` do not cross-match in either filtering or coverage.
     */
    @Test
    fun getRevealedClaims_arraysWildcardsAndCoverage() = runTest {
        val issuerKey = AsymmetricKey.anonymous(Crypto.createEcPrivateKey(EcCurve.P256), Algorithm.ESP256)

        // 6. Flat array disclosure: `["nationalities", 0]` keeps whole `nationalities` disclosure.
        val flatArraySdJwt = SdJwt.createFromMetadata(
            issuerKey = issuerKey,
            kbKey = null,
            random = Random(6),
            claims = buildJsonObject {
                put("iss", "https://issuer.example")
                putJsonArray("nationalities") {
                    add("DE")
                    add("US")
                    add("DK")
                }
                put("_sd", DisclosureMetadata(claimNames = listOf("nationalities")).toJsonObject())
            },
        )
        val flatArrayResult = flatArraySdJwt.filterWithRevealedClaims(listOf(pathOf("nationalities", 0)))
        val flatArrayMap = flatArrayResult.revealedClaims.filter { it.fromDisclosure }.byPathMap()
        assertEquals(
            mapOf(
                pathOf("nationalities", 0) to (JsonPrimitive("DE") to true),
                pathOf("nationalities", 1) to (JsonPrimitive("US") to true),
                pathOf("nationalities", 2) to (JsonPrimitive("DK") to true),
            ),
            flatArrayMap,
        )

        // 7. Selectively disclosable array with omitted index 0 preserves pre-redaction index 1.
        // 8. Mixed array (plain element at index 1 + `...` elements at indices 0 and 2).
        val sdAndMixedArraySdJwt = SdJwt.createFromMetadata(
            issuerKey = issuerKey,
            kbKey = null,
            random = Random(7),
            claims = buildJsonObject {
                put("iss", "https://issuer.example")
                putJsonArray("nationalities") {
                    add("DE")
                    add("US")
                    add("DK")
                }
                putJsonArray("mixed_roles") {
                    add("admin")
                    add("plain_viewer")
                    add("auditor")
                }
                put(
                    "_sd",
                    DisclosureMetadata(
                        arrayDisclosures = listOf(
                            DisclosureMetadata.ArrayDisclosure("nationalities"),
                            DisclosureMetadata.ArrayDisclosure("mixed_roles", listOf(0, 2)),
                        )
                    ).toJsonObject(),
                )
            },
        )
        val nat1Result = sdAndMixedArraySdJwt.filterWithRevealedClaims(listOf(pathOf("nationalities", 1)))
        val natPaths = nat1Result.revealedClaims
            .filter { (it.path[0] as? JsonPrimitive)?.content == "nationalities" }
            .byPathMap()
        assertEquals(mapOf(pathOf("nationalities", 1) to (JsonPrimitive("US") to true)), natPaths)
        // Mixed roles had plain index 1 sitting in clear jwtBody even when none of its SD items were requested.
        val mixedOnlyPlain = nat1Result.revealedClaims
            .filter { (it.path[0] as? JsonPrimitive)?.content == "mixed_roles" }
            .byPathMap()
        assertEquals(mapOf(pathOf("mixed_roles", 1) to (JsonPrimitive("plain_viewer") to false)), mixedOnlyPlain)

        val mixed0Result = sdAndMixedArraySdJwt.filterWithRevealedClaims(listOf(pathOf("mixed_roles", 0)))
        val mixedPaths = mixed0Result.revealedClaims
            .filter { (it.path[0] as? JsonPrimitive)?.content == "mixed_roles" }
            .byPathMap()
        assertEquals(
            mapOf(
                pathOf("mixed_roles", 0) to (JsonPrimitive("admin") to true),
                pathOf("mixed_roles", 1) to (JsonPrimitive("plain_viewer") to false),
            ),
            mixedPaths,
        )

        // 9. Array of flat objects with `null` wildcard reveals sibling fields on each element.
        val degreesSdJwt = SdJwt.createFromMetadata(
            issuerKey = issuerKey,
            kbKey = null,
            random = Random(8),
            claims = buildJsonObject {
                put("iss", "https://issuer.example")
                putJsonArray("degrees") {
                    add(
                        buildJsonObject {
                            put("type", "BSc")
                            put("uni", "Utopia U")
                        }
                    )
                    add(
                        buildJsonObject {
                            put("type", "MSc")
                            put("uni", "Gotham U")
                        }
                    )
                }
                put(
                    "_sd",
                    DisclosureMetadata(
                        arrayDisclosures = listOfArrayDisclosures("degrees")
                    ).toJsonObject(),
                )
            },
        )
        val degreesResult = degreesSdJwt.filterWithRevealedClaims(listOf(pathOf("degrees", null, "type")))
        val degreesDisclosed = degreesResult.revealedClaims.filter { it.fromDisclosure }.byPathMap()
        assertEquals(
            setOf(
                pathOf("degrees", 0, "type"),
                pathOf("degrees", 0, "uni"),
                pathOf("degrees", 1, "type"),
                pathOf("degrees", 1, "uni"),
            ),
            degreesDisclosed.keys,
        )

        // 10. Whole-object (`["address"]`) and whole-array (`["nationalities", null]`) coverage.
        assertTrue(SdJwt.requestedPathCovers(pathOf("address"), pathOf("address", "street_address")))
        assertTrue(SdJwt.requestedPathCovers(pathOf("address"), pathOf("address", "geo", "lat")))
        assertTrue(SdJwt.requestedPathCovers(pathOf("nationalities", null), pathOf("nationalities", 0)))
        assertTrue(SdJwt.requestedPathCovers(pathOf("nationalities", null), pathOf("nationalities", 2)))
        assertFalse(SdJwt.requestedPathCovers(pathOf(), pathOf("address", "country")))

        // 11. String `"0"` vs integer `0` path component disambiguation.
        assertFalse(SdJwt.requestedPathCovers(pathOf("items", 0), pathOf("items", "0")))
        assertFalse(SdJwt.requestedPathCovers(pathOf("items", "0"), pathOf("items", 0)))
        assertFalse(SdJwt.requestedPathCovers(pathOf("items", null), pathOf("items", "0")))
        assertTrue(SdJwt.requestedPathCovers(pathOf("items", "0"), pathOf("items", "0")))
        assertTrue(SdJwt.requestedPathCovers(pathOf("items", 0), pathOf("items", 0)))

        val numericKeySdJwt = SdJwt.create(
            issuerKey = issuerKey,
            kbKey = null,
            random = Random(9),
            claims = buildJsonObject {
                putJsonObject("obj") {
                    put("0", "zero-string-key")
                }
                putJsonArray("arr") {
                    add("zero-array-elem")
                }
            },
            nonSdClaims = buildJsonObject { put("iss", "https://issuer.example") },
        )
        // Integer index 0 must NOT match object string key "0"; string "0" must NOT match array index 0.
        val mismatchedTypes = numericKeySdJwt.filterWithRevealedClaims(
            listOf(pathOf("obj", 0), pathOf("arr", "0"))
        )
        assertTrue(mismatchedTypes.revealedClaims.none { it.fromDisclosure })

        val matchedTypes = numericKeySdJwt.filterWithRevealedClaims(
            listOf(pathOf("obj", "0"), pathOf("arr", 0))
        )
        assertEquals(
            setOf(pathOf("obj", "0"), pathOf("arr", 0)),
            matchedTypes.revealedClaims.filter { it.fromDisclosure }.map { it.path }.toSet(),
        )
    }

    /**
     * Verifies that [SdJwt.getRevealedClaims] enforces [DEFAULT_MAX_JSON_DEPTH] across both
     * chained object disclosures and chained array disclosures so untrusted SD-JWT inputs cannot
     * trigger unbounded recursion.
     */
    @Test
    fun getRevealedClaims_rejectsExcessiveNestingDepth() = runTest {
        val now = Clock.System.now()
        val issuerPrivKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val issuerCert = X509Cert.Builder(
            publicKey = issuerPrivKey.publicKey,
            signingKey = AsymmetricKey.anonymous(issuerPrivKey, Algorithm.ES256),
            serialNumber = ASN1Integer(1),
            subject = X500Name.fromName("CN=Test Issuer"),
            issuer = X500Name.fromName("CN=Test Issuer"),
            validFrom = now - 1.days,
            validUntil = now + 10.days,
        ).includeSubjectKeyIdentifier()
            .setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
            .build()
        val certifiedIssuer = AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(issuerCert)),
            privateKey = issuerPrivKey,
        )

        val (objDiscs, rootObjDigest) = buildChainedObjectDisclosures(DEFAULT_MAX_JSON_DEPTH + 5)
        val deepObjJws = buildJwt(
            type = "dc+sd-jwt",
            key = certifiedIssuer,
            creationTime = now,
            expiresIn = 10.days,
        ) {
            put("iss", "https://issuer.example")
            put("vct", "urn:example:vct")
            put("_sd_alg", "sha-256")
            putJsonArray("_sd") { add(rootObjDigest) }
        }
        val deepObjSdJwt = SdJwt.fromCompactSerialization("$deepObjJws~${objDiscs.joinToString("~")}~")
        assertFailsWith<IllegalArgumentException> {
            deepObjSdJwt.getRevealedClaims()
        }

        val (arrDiscs, rootArrDigest) = buildChainedArrayDisclosures(DEFAULT_MAX_JSON_DEPTH + 5)
        val deepArrJws = buildJwt(
            type = "dc+sd-jwt",
            key = certifiedIssuer,
            creationTime = now,
            expiresIn = 10.days,
        ) {
            put("iss", "https://issuer.example")
            put("vct", "urn:example:vct")
            put("_sd_alg", "sha-256")
            putJsonArray("arr") { add(buildJsonObject { put("...", rootArrDigest) }) }
        }
        val deepArrSdJwt = SdJwt.fromCompactSerialization("$deepArrJws~${arrDiscs.joinToString("~")}~")
        assertFailsWith<IllegalArgumentException> {
            deepArrSdJwt.getRevealedClaims()
        }
    }

    @Test
    fun enforcesDisclosureCapAndRejectsDagExpansionWithoutHanging() = runTest {
        val now = Clock.System.now()
        val issuerPrivKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val issuerCert = X509Cert.Builder(
            publicKey = issuerPrivKey.publicKey,
            signingKey = AsymmetricKey.anonymous(issuerPrivKey, Algorithm.ES256),
            serialNumber = ASN1Integer(10),
            subject = X500Name.fromName("CN=DAG Test Issuer"),
            issuer = X500Name.fromName("CN=DAG Test Issuer"),
            validFrom = now - 1.days,
            validUntil = now + 10.days,
        ).includeSubjectKeyIdentifier()
            .setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
            .build()
        val certifiedIssuer = AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(issuerCert)),
            privateKey = issuerPrivKey,
        )

        // 1. > MAX_DISCLOSURES is rejected by fromCompactSerialization
        val baseJwt = buildJwt(
            type = "dc+sd-jwt",
            key = certifiedIssuer,
            creationTime = now,
            expiresIn = 10.days,
        ) {
            put("iss", "https://issuer.example")
            put("vct", "urn:example:vct")
            put("_sd_alg", "sha-256")
        }
        val manyDisclosures = (0..SdJwt.MAX_DISCLOSURES).joinToString("~") { idx ->
            "[\"salt$idx\",\"k$idx\",\"v$idx\"]".encodeToByteString().toBase64Url()
        }
        assertFailsWith<IllegalArgumentException> {
            SdJwt.fromCompactSerialization("$baseJwt~$manyDisclosures~")
        }

        // 2. Repeated array disclosure references form a branching DAG of depth 30 (2^30 paths if unguarded)
        val leafDisc = "[\"leaf\",\"terminal\"]".encodeToByteString().toBase64Url()
        var childDigest = Crypto.digest(Algorithm.SHA256, leafDisc.encodeToByteString()).toBase64Url()
        val dagDisclosures = mutableListOf(leafDisc)
        for (level in 1..30) {
            val discStr = """["salt$level",[{"...":"$childDigest"},{"...":"$childDigest"}]]"""
                .encodeToByteString().toBase64Url()
            dagDisclosures.add(discStr)
            childDigest = Crypto.digest(Algorithm.SHA256, discStr.encodeToByteString()).toBase64Url()
        }
        val dagJws = buildJwt(
            type = "dc+sd-jwt",
            key = certifiedIssuer,
            creationTime = now,
            expiresIn = 10.days,
        ) {
            put("iss", "https://issuer.example")
            put("vct", "urn:example:vct")
            put("_sd_alg", "sha-256")
            putJsonArray("dag") { add(buildJsonObject { put("...", childDigest) }) }
        }
        val dagSdJwt = SdJwt.fromCompactSerialization("$dagJws~${dagDisclosures.joinToString("~")}~")
        assertFailsWith<IllegalArgumentException> {
            dagSdJwt.filter { _, _ -> true }
        }
        assertFailsWith<IllegalArgumentException> {
            dagSdJwt.verify(issuerPrivKey.publicKey)
        }
        assertFailsWith<IllegalArgumentException> {
            dagSdJwt.parseUnverifiedClaims()
        }

        // 3. Positive & negative verify vs parseUnverifiedClaims
        val validSdJwt = SdJwt.create(
            issuerKey = certifiedIssuer,
            kbKey = null,
            claims = buildJsonObject { put("given_name", "Erika") },
            nonSdClaims = buildJsonObject {
                put("iss", "https://issuer.example")
                put("vct", "urn:example:vct")
                put("iat", now.epochSeconds)
                put("exp", (now + 5.days).epochSeconds)
            },
        )
        val wrongKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
        assertFailsWith<SignatureVerificationException> {
            validSdJwt.verify(wrongKey)
        }
        assertEquals("Erika", validSdJwt.verify(issuerPrivKey.publicKey)["given_name"]!!.jsonPrimitive.content)
        assertEquals("Erika", validSdJwt.parseUnverifiedClaims()["given_name"]!!.jsonPrimitive.content)

        // 4. Empty x5c array fails with controlled IllegalStateException rather than NoSuchElementException
        val emptyX5cJwt = buildJwt(
            type = "dc+sd-jwt",
            key = AsymmetricKey.anonymous(issuerPrivKey, Algorithm.ES256),
            header = { putJsonArray("x5c") {} },
            creationTime = now,
            expiresIn = 5.days,
        ) {
            put("iss", "https://issuer.example")
            put("vct", "urn:example:vct")
        } + "~"
        val store = DocumentStore.Builder(
            storage = EphemeralStorage(),
            secureAreaRepository = SecureAreaRepository.Builder().build(),
        ).build()
        val cred = KeylessSdJwtVcCredential.create(
            document = store.createDocument(),
            asReplacementForIdentifier = null,
            domain = "sdjwt",
            vct = "urn:example:vct",
        )
        cred.certify(emptyX5cJwt.encodeToByteString())
        assertFailsWith<IllegalStateException> {
            cred.getClaims(null)
        }
    }

    @Test
    fun testDisallowReservedSdJwtVcClaimsAndNestedSelectiveDisclosure() = runTest {
        val issuerPrivKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val issuerKey = AsymmetricKey.anonymous(issuerPrivKey, Algorithm.ESP256)
        val holderKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val clearStatus = buildJsonObject {
            putJsonObject("status_list") {
                put("idx", 42)
                put("uri", "https://issuer.example/status/1")
            }
        }
        val validNonSdClaims = buildJsonObject {
            put("iss", "https://issuer.example")
            put("vct", "https://example.com/pid")
            put("status", clearStatus)
        }

        // 1. SdJwt.create (JsonObject and String overloads) rejects reserved and structural claims
        val disallowedCreateKeys = listOf(
            "iss", "exp", "nbf", "cnf", "aud", "vct", "vct#integrity", "status", "_sd", "_sd_alg", "..."
        )
        for (key in disallowedCreateKeys) {
            val claims = buildJsonObject {
                if (key == "status") put(key, clearStatus) else put(key, "value")
            }
            assertFailsWith<IllegalArgumentException>("Expected create() to reject '$key'") {
                SdJwt.create(
                    issuerKey = issuerKey,
                    kbKey = null,
                    claims = claims,
                    nonSdClaims = validNonSdClaims,
                )
            }
            assertFailsWith<IllegalArgumentException>("Expected create(String) to reject '$key'") {
                SdJwt.create(
                    issuerKey = issuerKey,
                    kbKey = null,
                    claims = claims.toString(),
                    nonSdClaims = validNonSdClaims.toString(),
                )
            }
        }

        // 2. SdJwt.createFromMetadata rejects explicit disclosure or _sd inside reserved claims
        for (key in listOf("vct", "vct#integrity", "status", "iss", "exp", "nbf", "cnf", "aud")) {
            val claimsWithExplicitName = buildJsonObject {
                put("iss", "https://issuer.example")
                put("vct", "https://example.com/pid")
                put("vct#integrity", "sha256-abc")
                put("status", clearStatus)
                put("exp", 2000000000L)
                put("nbf", 1700000000L)
                put("aud", "https://verifier.example")
                putJsonObject("cnf") { putJsonObject("jwk") { put("kty", "EC") } }
                putJsonObject("_sd") {
                    putJsonArray("claimNames") { add(key) }
                }
            }
            assertFailsWith<IllegalArgumentException>("Expected createFromMetadata() to reject '$key'") {
                SdJwt.createFromMetadata(issuerKey, null, claimsWithExplicitName)
            }
            assertFailsWith<IllegalArgumentException>("Expected createFromMetadata(String) to reject '$key'") {
                SdJwt.createFromMetadata(issuerKey, null, claimsWithExplicitName.toString())
            }
        }

        val claimsWithArrayDiscOnReserved = buildJsonObject {
            put("iss", "https://issuer.example")
            put("vct", "https://example.com/pid")
            putJsonObject("_sd") {
                putJsonArray("arrayDisclosures") {
                    add(buildJsonObject {
                        put("claimName", "vct")
                    })
                }
            }
        }
        assertFailsWith<IllegalArgumentException> {
            SdJwt.createFromMetadata(issuerKey, null, claimsWithArrayDiscOnReserved)
        }

        for (structural in listOf("_sd_alg", "...")) {
            val badStructuralClaims = buildJsonObject {
                put("iss", "https://issuer.example")
                put(structural, "bad")
            }
            assertFailsWith<IllegalArgumentException> {
                SdJwt.createFromMetadata(issuerKey, null, badStructuralClaims)
            }
        }

        for (reservedObjKey in listOf("status", "cnf")) {
            val nestedSdInReserved = buildJsonObject {
                put("iss", "https://issuer.example")
                put("vct", "https://example.com/pid")
                putJsonObject(reservedObjKey) {
                    putJsonObject("nested") {
                        putJsonObject("_sd") { put("discloseAll", true) }
                        put("idx", 1)
                    }
                }
            }
            assertFailsWith<IllegalArgumentException> {
                SdJwt.createFromMetadata(issuerKey, null, nestedSdInReserved)
            }
        }

        // 3. DisclosureMetadata.All keeps top-level reserved claims in clear & discloses nested employment.status
        val allMetadataClaims = buildJsonObject {
            put("iss", "https://issuer.example")
            put("vct", "https://example.com/pid")
            put("vct#integrity", "sha256-xyz")
            put("status", clearStatus)
            put("given_name", "Alice")
            putJsonObject("employment") {
                putJsonObject("_sd") { put("discloseAll", true) }
                put("status", "active")
            }
            putJsonObject("_sd") { put("discloseAll", true) }
        }
        val safeSdJwt = SdJwt.createFromMetadata(issuerKey, holderKey.publicKey, allMetadataClaims)
        assertEquals("https://example.com/pid", safeSdJwt.credentialType)
        assertTrue(safeSdJwt.jwtBody.containsKey("status"))
        assertTrue(safeSdJwt.jwtBody.containsKey("vct#integrity"))
        assertTrue(safeSdJwt.revocationStatus != null)
        val verifiedAll = safeSdJwt.verify(issuerPrivKey.publicKey)
        assertEquals("Alice", verifiedAll["given_name"]?.jsonPrimitive?.content)
        assertEquals(
            "active",
            verifiedAll["employment"]?.jsonObject?.get("status")?.jsonPrimitive?.content
        )

        // 4. Raw SD-JWTs with top-level disclosed vct/vct#integrity/status or _sd inside status/cnf fail
        // verify(), parseUnverifiedClaims(), and SdJwtKb.verify()
        suspend fun digestOf(disc: String): String =
            Crypto.digest(Algorithm.SHA256, disc.encodeToByteString()).toBase64Url()
        suspend fun rawSdJwt(payload: JsonObject, disclosures: List<String>): SdJwt {
            val jws = buildJwt(
                type = "dc+sd-jwt",
                key = issuerKey,
                creationTime = Instant.DISTANT_PAST,
            ) {
                payload.forEach { (k, v) -> put(k, v) }
            }
            val sb = StringBuilder(jws).append('~')
            disclosures.forEach { sb.append(it).append('~') }
            return SdJwt.fromCompactSerialization(sb.toString())
        }

        val cnfJwk = holderKey.publicKey.toJwk()
        val forbiddenDisclosures = listOf(
            """["s_vct_1","vct","https://example.com/pid"]""",
            """["s_int_1","vct#integrity","sha256-abc"]""",
            """["s_sts_1","status",{"status_list":{"idx":1,"uri":"https://ex.invalid"}}]""",
        )
        for (rawDisc in forbiddenDisclosures) {
            val encodedDisc = rawDisc.encodeToByteString().toBase64Url()
            val dig = digestOf(encodedDisc)
            val sdJwt = rawSdJwt(
                payload = buildJsonObject {
                    put("iss", "https://issuer.example")
                    put("iat", 1700000000L)
                    put("exp", 2000000000L)
                    putJsonObject("cnf") { put("jwk", cnfJwk) }
                    put("_sd_alg", "sha-256")
                    putJsonArray("_sd") { add(dig) }
                },
                disclosures = listOf(encodedDisc),
            )
            assertFailsWith<IllegalArgumentException> { sdJwt.verify(issuerPrivKey.publicKey) }
            assertFailsWith<IllegalArgumentException> { sdJwt.parseUnverifiedClaims() }
            val presented = sdJwt.present(
                signingKey = AsymmetricKey.anonymous(holderKey),
                nonce = "nonce-1",
                audience = "https://verifier.example",
                creationTime = Instant.fromEpochSeconds(1700000010),
            )
            assertFailsWith<IllegalArgumentException> {
                presented.verify(
                    issuerKey = issuerPrivKey.publicKey,
                    checkNonce = { it == "nonce-1" },
                    checkAudience = { it == "https://verifier.example" },
                    checkCreationTime = { true },
                )
            }
        }

        // Nested _sd inside top-level status / cnf
        val nestedDisc = """["s_nest_1","idx",99]""".encodeToByteString().toBase64Url()
        val nestedDig = digestOf(nestedDisc)
        val nestedStatusSdJwt = rawSdJwt(
            payload = buildJsonObject {
                put("iss", "https://issuer.example")
                put("vct", "https://example.com/pid")
                put("iat", 1700000000L)
                put("exp", 2000000000L)
                putJsonObject("cnf") { put("jwk", cnfJwk) }
                put("_sd_alg", "sha-256")
                putJsonObject("status") {
                    putJsonObject("status_list") {
                        put("uri", "https://ex.invalid")
                        putJsonArray("_sd") { add(nestedDig) }
                    }
                }
            },
            disclosures = listOf(nestedDisc),
        )
        assertFailsWith<IllegalArgumentException> { nestedStatusSdJwt.verify(issuerPrivKey.publicKey) }
        assertFailsWith<IllegalArgumentException> { nestedStatusSdJwt.parseUnverifiedClaims() }
        val nestedPresented = nestedStatusSdJwt.present(
            signingKey = AsymmetricKey.anonymous(holderKey),
            nonce = "nonce-2",
            audience = "https://verifier.example",
            creationTime = Instant.fromEpochSeconds(1700000010),
        )
        assertFailsWith<IllegalArgumentException> {
            nestedPresented.verify(
                issuerKey = issuerPrivKey.publicKey,
                checkNonce = { it == "nonce-2" },
                checkAudience = { it == "https://verifier.example" },
                checkCreationTime = { true },
            )
        }
    }
}
