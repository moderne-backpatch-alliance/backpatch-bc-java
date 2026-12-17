package org.bouncycastle.crypto.test;

import junit.framework.TestCase;
import org.bouncycastle.util.test.SimpleTest;
import org.bouncycastle.util.test.SimpleTestResult;

public class EdDSAVerifyLoopTest
    extends TestCase
{
    // Without the fix, verifying the loop regression vectors never returns: the time bound turns that hang into a failure.
    private static final long LIMIT_MILLIS = 120000;

    public void testEd25519RegressionVectors()
        throws Exception
    {
        performBounded(new Ed25519Test());
    }

    public void testEd448RegressionVectors()
        throws Exception
    {
        performBounded(new Ed448Test());
    }

    private static void performBounded(final SimpleTest test)
        throws Exception
    {
        final SimpleTestResult[] result = new SimpleTestResult[1];
        Thread t = new Thread(new Runnable()
        {
            public void run()
            {
                result[0] = (SimpleTestResult)test.perform();
            }
        });
        t.setDaemon(true);
        t.start();
        t.join(LIMIT_MILLIS);

        if (t.isAlive())
        {
            fail(test.getName() + " did not finish within " + LIMIT_MILLIS + " ms");
        }
        assertTrue(result[0].toString(), result[0].isSuccessful());
    }
}
