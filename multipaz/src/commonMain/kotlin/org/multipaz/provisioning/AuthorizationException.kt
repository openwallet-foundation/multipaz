package org.multipaz.provisioning

/**
 * Thrown when authorization failed permanently.
 *
 * @property code error code identifying the authorization failure.
 * @property description optional human-readable description of the failure, or `null`.
 */
class AuthorizationException(
    val code: String,
    val description: String?
): Exception(if (description != null) "$code: $description" else code)