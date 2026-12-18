package org.bouncycastle.asn1.cms.test;

import junit.framework.TestCase;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.DLSequence;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AuthenticatedData;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.oiw.OIWObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;

/**
 * RFC 5652 sec 9.1: digestAlgorithm and authAttrs must be present together in an AuthenticatedData.
 */
public class AuthenticatedDataTest
    extends TestCase
{
    private static final AlgorithmIdentifier MAC_ALG = new AlgorithmIdentifier(PKCSObjectIdentifiers.des_EDE3_CBC);
    private static final AlgorithmIdentifier DIGEST_ALG = new AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1);

    private static DLSequence build(boolean withDigest, boolean withAuthAttrs)
    {
        ASN1EncodableVector v = new ASN1EncodableVector();
        v.add(new ASN1Integer(0));
        v.add(new DERSet());
        v.add(MAC_ALG);
        if (withDigest)
        {
            v.add(new DERTaggedObject(false, 1, DIGEST_ALG));
        }
        v.add(new ContentInfo(CMSObjectIdentifiers.data, null));
        if (withAuthAttrs)
        {
            v.add(new DERTaggedObject(false, 2, new DERSet(
                new Attribute(CMSAttributes.contentType, new DERSet(CMSObjectIdentifiers.data)))));
        }
        v.add(new DEROctetString(new byte[16]));
        return new DLSequence(v);
    }

    public void testConsistentPairingsAccepted()
    {
        AuthenticatedData none = AuthenticatedData.getInstance(build(false, false));
        assertNull(none.getDigestAlgorithm());
        assertNull(none.getAuthAttrs());

        AuthenticatedData both = AuthenticatedData.getInstance(build(true, true));
        assertNotNull(both.getDigestAlgorithm());
        assertNotNull(both.getAuthAttrs());
    }

    public void testDigestAbsentAuthAttrsPresentRejected()
    {
        try
        {
            AuthenticatedData.getInstance(build(false, true));
            fail("AuthenticatedData must reject authAttrs without digestAlgorithm");
        }
        catch (IllegalArgumentException e)
        {
            assertEquals("digestAlgorithm and authAttrs must be set together", e.getMessage());
        }
    }

    public void testDigestPresentAuthAttrsAbsentRejected()
    {
        try
        {
            AuthenticatedData.getInstance(build(true, false));
            fail("AuthenticatedData must reject digestAlgorithm without authAttrs");
        }
        catch (IllegalArgumentException e)
        {
            assertEquals("digestAlgorithm and authAttrs must be set together", e.getMessage());
        }
    }
}
