/*
 * TLS-Scanner - A TLS configuration and analysis tool based on TLS-Attacker
 *
 * Copyright 2017-2023 Ruhr University Bochum, Paderborn University, Technology Innovation Institute, and Hackmanit GmbH
 *
 * Licensed under Apache License, Version 2.0
 * http://www.apache.org/licenses/LICENSE-2.0.txt
 */
package de.rub.nds.tlsscanner.serverscanner.probe;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import de.rub.nds.protocol.constants.NamedEllipticCurveParameters;
import de.rub.nds.tlsattacker.core.constants.NamedGroup;
import java.util.List;
import org.junit.jupiter.api.Test;

public class CertificateProbeTest {

    @Test
    public void testFindGroupMatchesTheGroupOfTheVersionUnderTest() {
        NamedEllipticCurveParameters curve = NamedEllipticCurveParameters.BRAINPOOLP256R1;
        assertEquals(
                NamedGroup.BRAINPOOLP256R1TLS13,
                CertificateProbe.findGroup(
                        List.of(NamedGroup.SECP256R1, NamedGroup.BRAINPOOLP256R1TLS13), curve));
        assertEquals(
                NamedGroup.BRAINPOOLP256R1,
                CertificateProbe.findGroup(
                        List.of(NamedGroup.SECP256R1, NamedGroup.BRAINPOOLP256R1), curve));
    }

    @Test
    public void testFindGroupMatchesNothingForACurveNotUnderTest() {
        assertNull(
                CertificateProbe.findGroup(
                        List.of(NamedGroup.SECP384R1), NamedEllipticCurveParameters.SECP256R1));
        assertNull(CertificateProbe.findGroup(List.of(NamedGroup.SECP256R1), null));
    }
}
