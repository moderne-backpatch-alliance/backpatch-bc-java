package org.bouncycastle.pkix.test;

import junit.framework.TestCase;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.RFC4519Style;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralSubtree;
import org.bouncycastle.pkix.PKIXNameConstraintValidator;
import org.bouncycastle.pkix.PKIXNameConstraintValidatorException;
import org.bouncycastle.util.Properties;

public class NameConstraintBypassTest
    extends TestCase
{
    public void testTrailingDotIsExcluded()
        throws Exception
    {
        checkExcluded(GeneralName.rfc822Name, "bank.com", "ceo@bank.com");
        checkExcluded(GeneralName.rfc822Name, "bank.com", "ceo@bank.com.");
        checkExcluded(GeneralName.uniformResourceIdentifier, "competitor.example", "https://competitor.example/");
        checkExcluded(GeneralName.uniformResourceIdentifier, "competitor.example", "https://competitor.example./");
    }

    public void testDirectoryNameMustBeAnInitialPrefix()
    {
        GeneralName permitted = directoryName("ou=permittedSubtree1, o=Test Certificates 2011, c=US");

        assertTrue("prefix subject must be permitted", isPermitted(permitted,
            directoryName("cn=Valid DN nameConstraints EE Certificate Test1, ou=permittedSubtree1, o=Test Certificates 2011, c=US")));
        assertFalse("subject with an RDN prepended before the permitted sequence must not be permitted", isPermitted(permitted,
            directoryName("cn=Valid DN nameConstraints EE Certificate Test1, ou=permittedSubtree1, o=Test Certificates 2011, c=US, o=Injected")));
    }

    public void testSGP22MatchingOnlyWhenEnabled()
    {
        GeneralName subtree = new GeneralName(GeneralName.directoryName, new X500Name("O=VALID, serialNumber=89034011"));
        GeneralName subject = new GeneralName(GeneralName.directoryName,
            new X500Name("C=ES, O=VALID, CN=VALID EUICC CD, OU=VALID, serialNumber=89034011026140000000000000001332"));

        assertFalse("SGP.22 subject must be rejected by default", isPermitted(subtree, subject));

        System.setProperty(Properties.X509_SGP22_NAME_CONSTRAINTS, "true");
        try
        {
            assertTrue("SGP.22 subject must be permitted when enabled", isPermitted(subtree, subject));
        }
        finally
        {
            System.clearProperty(Properties.X509_SGP22_NAME_CONSTRAINTS);
        }
    }

    private static GeneralName directoryName(String name)
    {
        return new GeneralName(GeneralName.directoryName, new X500Name(RFC4519Style.INSTANCE, name));
    }

    private static void checkExcluded(int tag, String constraint, String name)
        throws Exception
    {
        PKIXNameConstraintValidator validator = new PKIXNameConstraintValidator();
        validator.addExcludedSubtree(new GeneralSubtree(new GeneralName(tag, constraint)));
        try
        {
            validator.checkExcluded(new GeneralName(tag, name));
            fail(name + " must be caught by the excluded " + constraint + " subtree");
        }
        catch (PKIXNameConstraintValidatorException e)
        {
            // expected
        }
    }

    private static boolean isPermitted(GeneralName permitted, GeneralName subject)
    {
        PKIXNameConstraintValidator validator = new PKIXNameConstraintValidator();
        validator.intersectPermittedSubtree(new GeneralSubtree(permitted));
        try
        {
            validator.checkPermitted(subject);
            return true;
        }
        catch (PKIXNameConstraintValidatorException e)
        {
            return false;
        }
    }
}
