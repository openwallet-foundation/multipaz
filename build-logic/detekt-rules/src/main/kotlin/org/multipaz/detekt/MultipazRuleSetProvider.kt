package org.multipaz.detekt

import io.gitlab.arturbosch.detekt.api.Config
import io.gitlab.arturbosch.detekt.api.RuleSet
import io.gitlab.arturbosch.detekt.api.RuleSetProvider

/**
 * Registers Multipaz-specific custom Detekt rules under the `multipaz` rule set.
 */
class MultipazRuleSetProvider : RuleSetProvider {
    override val ruleSetId: String = "multipaz"

    override fun instance(config: Config): RuleSet = RuleSet(
        ruleSetId,
        listOf(
            NoByteArrayInDataClass(config),
            MissingKDocParam(config),
            MissingKDocReturn(config),
            MissingKDocThrows(config),
        )
    )
}
