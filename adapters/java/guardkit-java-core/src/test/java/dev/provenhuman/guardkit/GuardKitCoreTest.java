package dev.provenhuman.guardkit;

import org.junit.jupiter.api.Test;

class GuardKitCoreTest {

    @Test
    void originTokenConstantTimeAndDuplicateRejection() {
        CoreTestSuite.testOriginTokenConstantTimeAndDuplicateRejection();
    }

    @Test
    void failClosedWhenOriginTokenMissingFromConfig() {
        CoreTestSuite.testFailClosedWhenOriginTokenMissingFromConfig();
    }

    @Test
    void proxyHeaderParsingAndForgedHeaderRejection() {
        CoreTestSuite.testProxyHeaderParsingAndForgedHeaderRejectionOnInvalidToken();
    }

    @Test
    void pathNormalizationAndSpringMatrixParameterBypassPrevention() {
        CoreTestSuite.testPathNormalizationAndSpringMatrixParameterBypassPrevention();
    }

    @Test
    void crlfLogInjectionSanitizationInMdc() {
        CoreTestSuite.testCrlfLogInjectionSanitizationInMdc();
    }

    @Test
    void verifiedAgentMandateAndWebBotAuth() {
        CoreTestSuite.testVerifiedAgentMandateAndWebBotAuth();
    }

    @Test
    void paidX402AndRequirePaidPolicy() {
        CoreTestSuite.testPaidX402AndRequirePaidPolicy();
    }

    @Test
    void requireHumanPolicyStrictChecks() {
        CoreTestSuite.testRequireHumanPolicyStrictChecks();
    }

    @Test
    void shadowModeRespectsObserveOnlyContract() {
        CoreTestSuite.testShadowModeRespectsObserveOnlyContract();
    }

    @Test
    void localFallbackScoring() {
        CoreTestSuite.testLocalFallbackScoring();
    }

    @Test
    void contextHolderScopedCleanup() {
        CoreTestSuite.testContextHolderScopedCleanup();
    }

    @Test
    void malformedScoreFallsBackFailClosedAndHealthBypassIgnoresLocalBlock() {
        CoreTestSuite.testMalformedScoreFallsBackFailClosedAndHealthBypassIgnoresLocalBlock();
    }
}
