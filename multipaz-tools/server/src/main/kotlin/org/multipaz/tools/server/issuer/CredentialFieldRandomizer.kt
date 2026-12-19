@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server.issuer

import kotlinx.datetime.DateTimeUnit
import kotlinx.datetime.LocalDate
import kotlinx.datetime.TimeZone
import kotlinx.datetime.plus
import kotlinx.datetime.toLocalDateTime
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlin.random.Random
import kotlin.time.Instant

/**
 * Response returned by `GET /api/issuer/randomize` for an individual document-specific field.
 */
@Serializable
data class RandomizeFieldResponseDto(
    val kind: String,
    val value: String? = null,
    @SerialName("driving_privileges") val drivingPrivileges: List<DrivingPrivilegeRowDto>? = null,
)

/**
 * Offline deterministic-interface random generator for document-specific credential claims
 * (document numbers, payment references, loyalty memberships/merchants, and
 * procedural movie ticket titles/cinemas).
 *
 * Accepts an injectable [Random] so unit tests remain fully reproducible.
 */
object CredentialFieldRandomizer {
    const val KIND_MDL_DOCUMENT_NUMBER = "mdl_document_number"
    const val KIND_MDL_ADMINISTRATIVE_NUMBER = "mdl_administrative_number"
    const val KIND_MDL_DRIVING_PRIVILEGES = "mdl_driving_privileges"
    const val KIND_PHOTO_ID_DOCUMENT_NUMBER = "photo_id_document_number"
    const val KIND_PID_DOCUMENT_NUMBER = "pid_document_number"
    const val KIND_LOYALTY_MERCHANT_NAME = "loyalty_merchant_name"
    const val KIND_LOYALTY_MEMBERSHIP_NUMBER = "loyalty_membership_number"
    const val KIND_LOYALTY_TIER = "loyalty_tier"
    const val KIND_PAYMENT_ISSUER_NAME = "payment_issuer_name"
    const val KIND_PAYMENT_MASKED_ACCOUNT_REFERENCE = "payment_masked_account_reference"
    const val KIND_PAYMENT_INSTRUMENT_ID = "payment_instrument_id"
    const val KIND_PAYMENT_CREDENTIAL_ID = "payment_credential_id"
    const val KIND_PAYMENT_NETWORK = "payment_network"
    const val KIND_PAYMENT_LAST_FOUR = "payment_last_four"
    const val KIND_MOVIE_TITLE = "movie_title"
    const val KIND_MOVIE_CINEMA = "movie_cinema"
    const val KIND_MOVIE_TICKET_ID = "movie_ticket_id"
    const val KIND_MOVIE_SHOW_DATE_TIME = "movie_show_date_time"
    const val KIND_MOVIE_RATING = "movie_rating"
    const val KIND_MOVIE_THEATER_ID = "movie_theater_id"
    const val KIND_MOVIE_SEAT_ID = "movie_seat_id"
    const val KIND_MOVIE_PARKING_OPTION = "movie_parking_option"

    private val DRIVING_CATEGORY_SETS = listOf(
        listOf("B"),
        listOf("A", "B"),
        listOf("B", "C"),
        listOf("AM", "B"),
        listOf("B", "BE"),
        listOf("A1", "B"),
    )

    private val LOYALTY_TIERS = listOf("basic", "silver", "gold", "platinum", "elite")

    private val LOYALTY_MERCHANT_PREFIXES = listOf(
        "Utopia", "Summit", "Cascade", "Harbor", "Meridian", "Evergreen",
        "Solstice", "Northstar", "Lumina", "Crestline", "Alder", "Beacon",
        "Verdant", "Silverline", "Oakhaven", "Pacific", "Copperleaf", "Aurora",
    )

    private val LOYALTY_MERCHANT_NOUNS = listOf(
        "Wholesale", "Roasters", "Grocers", "Market", "Outfitters", "Goods",
        "Co-op", "Supply Co.", "Books", "Hardware", "Provisions", "Apothecary",
        "Bakery", "Electronics", "Foods",
    )

    private val PAYMENT_ISSUERS = listOf(
        "Bank of Utopia",
        "First Meridian Bank",
        "Harbor Trust Bank",
        "Utopia Credit Union",
        "Solstice Financial",
        "Apex Digital Bank",
        "Northstar Trust",
        "Cascade Commerce Bank",
        "Summit National Bank",
        "Verdant Savings",
    )

    private val PAYMENT_NETWORKS = listOf("multipaz", "visa", "mastercard", "amex", "discover")

    private val MOVIE_RATINGS = listOf("G", "PG", "PG-13", "R", "NR")

    private val SHOWTIMES = listOf("13:15", "14:45", "16:30", "17:45", "19:00", "19:30", "20:15", "21:10", "21:45")

    private val THEATER_IDS = (1..12).map { "Screen $it" } + listOf("IMAX Hall A", "Dolby Hall B")

    private val SEAT_ROWS = listOf("A", "B", "C", "D", "E", "F", "G", "H", "J", "K", "L", "M")

    private val CINEMA_PREFIXES = listOf(
        "Grand Utopia",
        "Starlight",
        "Arcadia",
        "Neon Harbor",
        "The Bijou",
        "Silver Screen",
        "Meridian",
        "Crestline",
        "Solstice",
        "Velvet Curtain",
        "Orion",
        "Beacon Hill",
        "Majestic",
        "Paramount Plaza",
    )

    private val CINEMA_VENUES = listOf(
        "Cinema",
        "IMAX 12",
        "Multiplex",
        "Cineplex",
        "Regent",
        "Playhouse",
        "Picture House",
        "Theater",
        "Drafthouse",
        "Art House",
    )

    private val MOVIE_ADJECTIVES = listOf(
        "Crimson", "Silent", "Glass", "Midnight", "Electric", "Hollow", "Velvet", "Shattered",
        "Forgotten", "Quantum", "Emerald", "Obsidian", "Silver", "Vanishing", "Solar", "Frozen",
        "Golden", "Rogue", "Parallel", "Paper", "Driftwood", "Iron", "Amber", "Nocturnal",
        "Secret", "Endless", "Astral", "Broken", "Wild", "Sunken",
    )

    private val MOVIE_NOUNS = listOf(
        "Meridian", "Horizon", "Compass", "Labyrinth", "Signal", "Harbor", "Canopy", "Citadel",
        "Archive", "Protocol", "Echo", "Alibi", "Voyage", "Lantern", "Mirage", "Frequency",
        "Passage", "Cipher", "Engine", "Station", "Symphony", "Chronicle", "Paradox", "Voyager",
        "Orbit", "Lighthouse", "Atlas", "Sanctuary", "Frontier", "Shadow",
    )

    private val MOVIE_PLURAL_NOUNS = listOf(
        "Echoes", "Signals", "Ghosts", "Keepers", "Fragments", "Runners", "Bridges", "Shadows",
        "Voyagers", "Architects", "Embers", "Legends", "Towers", "Tides", "Drifters", "Memories",
        "Watchers", "Pillars", "Keys", "Orbits", "Maps", "Voices", "Skies", "Letters", "Winds",
    )

    private val MOVIE_REALMS = listOf(
        "Kepler", "Arcadia", "Utopia", "Europa", "Borealis", "Caspia", "Solara", "Aurelia",
        "Veridian", "Avalon", "Hyperion", "Novara", "Kestrel", "Lyra", "Tarsus", "Helios",
        "Valkyria", "Sable", "Cinder", "Meridian", "Vesper", "Alder", "Oakhaven", "Caldera",
    )

    private val MOVIE_JOURNEYS = listOf(
        "Night Train", "Last Ferry", "Escape", "Flight", "Detour", "Return", "Signal",
        "Passage", "Countdown", "Dispatch", "Broadcast", "Express", "Journey", "Drift",
        "Chasing", "Letters", "Shadows", "Postcards",
    )

    private val MOVIE_PREPOSITIONS = listOf(
        "Beneath", "Beyond", "Across", "Inside", "Above", "After", "Before", "Toward",
        "Under", "Between", "Through", "Without",
    )

    private val MOVIE_PLACES = listOf(
        "Sector 9", "Utopia Bay", "Pier 14", "Cloud City", "Old Harbor", "Station 7",
        "Red Ridge", "Westbrook", "Northgate", "Glass Harbor", "Sunfall", "Salt Flats",
        "Pinecrest", "Beacon Point", "Copper Valley", "Neon District", "Silver Crossing",
    )

    private val MOVIE_CODEWORDS = listOf(
        "Protocol", "Project", "Vector", "Horizon", "Station", "Frequency", "Cipher",
        "Unit", "Directive", "Sequence", "Apollo", "Nexus", "Helix", "Latitude",
        "Outpost", "Channel", "Module", "District",
    )

    private val MOVIE_MOODS = listOf(
        "Quiet", "Sudden", "Distant", "Final", "Fragile", "Restless", "Brilliant", "Fleeting",
        "Luminous", "Borrowed", "Hidden", "Strange", "Familiar", "Unfinished", "Timeless",
    )

    private val MOVIE_EVENTS = listOf(
        "Solstice", "Departure", "Interlude", "Eclipse", "Reunion", "Overture", "Detour",
        "Equinox", "Encounter", "Awakening", "Confession", "Broadcast", "Winter", "Summer",
        "Crossing", "Storm", "Promise", "Harvest",
    )

    private val MOVIE_SUBTITLES = listOf(
        ": Zero Hour",
        ": Part II",
        ": Reckoning",
        ": Aftermath",
        ": Horizon",
        ": Genesis",
        ": First Light",
        ": Endgame",
    )

    /**
     * Generates a random value for the allowlisted [kind].
     *
     * @throws IllegalArgumentException if [kind] is unknown or [birthDateRaw] is malformed.
     */
    fun randomize(
        kind: String,
        now: Instant,
        birthDateRaw: String? = null,
        givenName: String? = null,
        random: Random = Random.Default,
    ): RandomizeFieldResponseDto {
        val today = now.toLocalDateTime(TimeZone.UTC).date
        val birthDate = birthDateRaw?.trim()?.takeIf { it.isNotEmpty() }?.let { raw ->
            try {
                LocalDate.parse(raw)
            } catch (e: IllegalArgumentException) {
                throw IllegalArgumentException("Invalid birth_date (expected YYYY-MM-DD)", e)
            }
        }
        return when (kind) {
            KIND_MDL_DOCUMENT_NUMBER -> RandomizeFieldResponseDto(kind, value = generateMdlDocumentNumber(random))
            KIND_MDL_ADMINISTRATIVE_NUMBER -> RandomizeFieldResponseDto(kind, value = generateAdministrativeNumber(random))
            KIND_MDL_DRIVING_PRIVILEGES -> RandomizeFieldResponseDto(kind, drivingPrivileges = generateDrivingPrivileges(today, random))
            KIND_PHOTO_ID_DOCUMENT_NUMBER -> RandomizeFieldResponseDto(kind, value = generatePhotoIdDocumentNumber(random))
            KIND_PID_DOCUMENT_NUMBER -> RandomizeFieldResponseDto(kind, value = generatePidDocumentNumber(random))
            KIND_LOYALTY_MERCHANT_NAME -> RandomizeFieldResponseDto(kind, value = generateLoyaltyMerchantName(random))
            KIND_LOYALTY_MEMBERSHIP_NUMBER -> RandomizeFieldResponseDto(kind, value = generateLoyaltyMembershipNumber(random))
            KIND_LOYALTY_TIER -> RandomizeFieldResponseDto(kind, value = generateLoyaltyTier(random))
            KIND_PAYMENT_ISSUER_NAME -> RandomizeFieldResponseDto(kind, value = generatePaymentIssuerName(random))
            KIND_PAYMENT_MASKED_ACCOUNT_REFERENCE -> RandomizeFieldResponseDto(kind, value = maskLastFour(generateLastFour(random)))
            KIND_PAYMENT_INSTRUMENT_ID -> RandomizeFieldResponseDto(kind, value = generatePaymentInstrumentId(givenName, generateLastFour(random), random))
            KIND_PAYMENT_CREDENTIAL_ID -> RandomizeFieldResponseDto(kind, value = generatePaymentCredentialId(random))
            KIND_PAYMENT_NETWORK -> RandomizeFieldResponseDto(kind, value = generatePaymentNetwork(random))
            KIND_PAYMENT_LAST_FOUR -> RandomizeFieldResponseDto(kind, value = generateLastFour(random))
            KIND_MOVIE_TITLE -> RandomizeFieldResponseDto(kind, value = generateMovieTitle(random))
            KIND_MOVIE_CINEMA -> RandomizeFieldResponseDto(kind, value = generateMovieCinema(random))
            KIND_MOVIE_TICKET_ID -> RandomizeFieldResponseDto(kind, value = generateMovieTicketId(random))
            KIND_MOVIE_SHOW_DATE_TIME -> RandomizeFieldResponseDto(kind, value = generateMovieShowDateTime(today, random))
            KIND_MOVIE_RATING -> RandomizeFieldResponseDto(kind, value = generateMovieRating(random))
            KIND_MOVIE_THEATER_ID -> RandomizeFieldResponseDto(kind, value = generateMovieTheaterId(random))
            KIND_MOVIE_SEAT_ID -> RandomizeFieldResponseDto(kind, value = generateMovieSeatId(random))
            KIND_MOVIE_PARKING_OPTION -> RandomizeFieldResponseDto(kind, value = generateMovieParkingOption(random))
            else -> throw IllegalArgumentException("Unknown randomizer kind '$kind'")
        }
    }

    fun generateDigits(count: Int, random: Random = Random.Default): String =
        buildString(count) {
            repeat(count) { append(random.nextInt(10)) }
        }

    fun generateLastFour(random: Random = Random.Default): String = generateDigits(4, random)

    fun maskLastFour(lastFour: String): String = "************${lastFour.takeLast(4).padStart(4, '0')}"

    fun generateMdlDocumentNumber(random: Random = Random.Default): String =
        "DL-${generateDigits(8, random)}"

    fun generateAdministrativeNumber(random: Random = Random.Default): String =
        "ADM-${generateDigits(6, random)}"

    fun generatePhotoIdDocumentNumber(random: Random = Random.Default): String =
        "UTO-${generateDigits(8, random)}"

    fun generatePidDocumentNumber(random: Random = Random.Default): String =
        "PID-${generateDigits(8, random)}"

    fun generateDrivingPrivileges(today: LocalDate, random: Random = Random.Default): List<DrivingPrivilegeRowDto> {
        val cats = DRIVING_CATEGORY_SETS[random.nextInt(DRIVING_CATEGORY_SETS.size)]
        val issue = today.toString()
        val expiry = today.plus(5, DateTimeUnit.YEAR).toString()
        return cats.map { cat ->
            DrivingPrivilegeRowDto(vehicleCategoryCode = cat, issueDate = issue, expiryDate = expiry)
        }
    }

    fun generateLoyaltyMerchantName(random: Random = Random.Default): String =
        "${LOYALTY_MERCHANT_PREFIXES.random(random)} ${LOYALTY_MERCHANT_NOUNS.random(random)}"

    fun generateLoyaltyMembershipNumber(random: Random = Random.Default): String =
        "MEM-${generateDigits(6, random)}"

    fun generateLoyaltyTier(random: Random = Random.Default): String =
        LOYALTY_TIERS[random.nextInt(LOYALTY_TIERS.size)]

    fun generatePaymentIssuerName(random: Random = Random.Default): String =
        PAYMENT_ISSUERS[random.nextInt(PAYMENT_ISSUERS.size)]

    fun generatePaymentInstrumentId(
        givenName: String?,
        lastFour: String? = null,
        random: Random = Random.Default,
    ): String {
        val effectiveLastFour = lastFour ?: generateLastFour(random)
        val sanitized = givenName
            ?.uppercase()
            ?.replace(Regex("[^A-Z0-9]+"), "")
            ?.take(8)
            ?.takeIf { it.isNotEmpty() }
            ?: buildString(4) { repeat(4) { append(('A'..'Z').random(random)) } }
        return "pi-$sanitized-$effectiveLastFour"
    }

    fun generatePaymentCredentialId(random: Random = Random.Default): String =
        "urn:multipaz:cred:pi-${generateDigits(8, random)}"

    fun generatePaymentNetwork(random: Random = Random.Default): String =
        PAYMENT_NETWORKS[random.nextInt(PAYMENT_NETWORKS.size)]

    fun generateMovieTitle(random: Random = Random.Default): String {
        val base = when (random.nextInt(6)) {
            0 -> "The ${MOVIE_ADJECTIVES.random(random)} ${MOVIE_NOUNS.random(random)}"
            1 -> "${MOVIE_PLURAL_NOUNS.random(random)} of ${MOVIE_REALMS.random(random)}"
            2 -> {
                val prep = if (random.nextBoolean()) "to" else "from"
                "${MOVIE_JOURNEYS.random(random)} $prep ${MOVIE_PLACES.random(random)}"
            }
            3 -> "${MOVIE_CODEWORDS.random(random)} ${random.nextInt(1, 2100)}"
            4 -> "${MOVIE_PREPOSITIONS.random(random)} the ${MOVIE_ADJECTIVES.random(random)} ${MOVIE_NOUNS.random(random)}"
            else -> "A ${MOVIE_MOODS.random(random)} ${MOVIE_EVENTS.random(random)}"
        }
        return if (random.nextInt(100) < 15) "$base${MOVIE_SUBTITLES.random(random)}" else base
    }

    fun generateMovieCinema(random: Random = Random.Default): String =
        "${CINEMA_PREFIXES.random(random)} ${CINEMA_VENUES.random(random)}"

    fun generateMovieTicketId(random: Random = Random.Default): String =
        "TKT-${generateDigits(6, random)}"

    fun generateMovieShowDateTime(today: LocalDate, random: Random = Random.Default): String {
        val offsetDays = random.nextInt(1, 15)
        val date = today.plus(offsetDays, DateTimeUnit.DAY)
        val time = SHOWTIMES.random(random)
        return "${date}T$time"
    }

    fun generateMovieRating(random: Random = Random.Default): String =
        MOVIE_RATINGS.random(random)

    fun generateMovieTheaterId(random: Random = Random.Default): String =
        THEATER_IDS.random(random)

    fun generateMovieSeatId(random: Random = Random.Default): String =
        "${SEAT_ROWS.random(random)}${random.nextInt(1, 25)}"

    fun generateMovieParkingOption(random: Random = Random.Default): String =
        random.nextBoolean().toString()
}
