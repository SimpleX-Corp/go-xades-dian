package xades

import (
	"encoding/xml"
)

// signatureXML represents the complete ds:Signature element.
type signatureXML struct {
	XMLName        xml.Name        `xml:"ds:Signature"`
	XMLNS          string          `xml:"xmlns:ds,attr"`
	ID             string          `xml:"Id,attr"`
	SignedInfo     signedInfoXML   `xml:"ds:SignedInfo"`
	SignatureValue signatureValue  `xml:"ds:SignatureValue"`
	KeyInfo        keyInfoXML      `xml:"ds:KeyInfo"`
	Object         objectXML       `xml:"ds:Object"`
}

type signedInfoXML struct {
	CanonicalizationMethod canonicalizationMethod `xml:"ds:CanonicalizationMethod"`
	SignatureMethod        signatureMethod        `xml:"ds:SignatureMethod"`
	References             []referenceXML         `xml:"ds:Reference"`
}

type canonicalizationMethod struct {
	Algorithm string `xml:"Algorithm,attr"`
}

type signatureMethod struct {
	Algorithm string `xml:"Algorithm,attr"`
}

type referenceXML struct {
	ID           string        `xml:"Id,attr,omitempty"`
	URI          string        `xml:"URI,attr"`
	Type         string        `xml:"Type,attr,omitempty"`
	Transforms   *transformsXML `xml:"ds:Transforms,omitempty"`
	DigestMethod digestMethod  `xml:"ds:DigestMethod"`
	DigestValue  string        `xml:"ds:DigestValue"`
}

type transformsXML struct {
	Transforms []transformXML `xml:"ds:Transform"`
}

type transformXML struct {
	Algorithm string `xml:"Algorithm,attr"`
}

type digestMethod struct {
	Algorithm string `xml:"Algorithm,attr"`
}

type signatureValue struct {
	ID    string `xml:"Id,attr,omitempty"`
	Value string `xml:",chardata"`
}

type keyInfoXML struct {
	ID       string      `xml:"Id,attr,omitempty"`
	X509Data x509DataXML `xml:"ds:X509Data"`
	KeyValue *keyValueXML `xml:"ds:KeyValue,omitempty"`
}

type x509DataXML struct {
	X509Certificate string `xml:"ds:X509Certificate"`
}

type keyValueXML struct {
	RSAKeyValue *rsaKeyValueXML `xml:"ds:RSAKeyValue,omitempty"`
}

type rsaKeyValueXML struct {
	Modulus  string `xml:"ds:Modulus"`
	Exponent string `xml:"ds:Exponent"`
}

type objectXML struct {
	QualifyingProperties qualifyingPropertiesXML `xml:"xades:QualifyingProperties"`
}

type qualifyingPropertiesXML struct {
	XMLNS            string             `xml:"xmlns:xades,attr"`
	ID               string             `xml:"Id,attr,omitempty"`
	Target           string             `xml:"Target,attr"`
	SignedProperties signedPropertiesXML `xml:"xades:SignedProperties"`
}

type signedPropertiesXML struct {
	ID                        string                      `xml:"Id,attr"`
	SignedSignatureProperties signedSignaturePropertiesXML `xml:"xades:SignedSignatureProperties"`
	SignedDataObjectProperties *signedDataObjectPropertiesXML `xml:"xades:SignedDataObjectProperties,omitempty"`
}

type signedSignaturePropertiesXML struct {
	SigningTime                 string                       `xml:"xades:SigningTime"`
	SigningCertificate          signingCertificateXML        `xml:"xades:SigningCertificate"`
	SignaturePolicyIdentifier   signaturePolicyIdentifierXML `xml:"xades:SignaturePolicyIdentifier"`
	SignerRole                  *signerRoleXML               `xml:"xades:SignerRole,omitempty"`
}

type signingCertificateXML struct {
	Certs []certXML `xml:"xades:Cert"`
}

type certXML struct {
	CertDigest   certDigestXML   `xml:"xades:CertDigest"`
	IssuerSerial issuerSerialXML `xml:"xades:IssuerSerial"`
}

type certDigestXML struct {
	DigestMethod digestMethod `xml:"ds:DigestMethod"`
	DigestValue  string       `xml:"ds:DigestValue"`
}

type issuerSerialXML struct {
	X509IssuerName   string `xml:"ds:X509IssuerName"`
	X509SerialNumber string `xml:"ds:X509SerialNumber"`
}

type signaturePolicyIdentifierXML struct {
	SignaturePolicyId signaturePolicyIdXML `xml:"xades:SignaturePolicyId"`
}

type signaturePolicyIdXML struct {
	SigPolicyId   sigPolicyIdXML   `xml:"xades:SigPolicyId"`
	SigPolicyHash sigPolicyHashXML `xml:"xades:SigPolicyHash"`
}

type sigPolicyIdXML struct {
	Identifier  string `xml:"xades:Identifier"`
	Description string `xml:"xades:Description,omitempty"`
}

type sigPolicyHashXML struct {
	DigestMethod digestMethod `xml:"ds:DigestMethod"`
	DigestValue  string       `xml:"ds:DigestValue"`
}

type signerRoleXML struct {
	ClaimedRoles claimedRolesXML `xml:"xades:ClaimedRoles"`
}

type claimedRolesXML struct {
	ClaimedRole []string `xml:"xades:ClaimedRole"`
}

type signedDataObjectPropertiesXML struct {
	DataObjectFormat *dataObjectFormatXML `xml:"xades:DataObjectFormat,omitempty"`
}

type dataObjectFormatXML struct {
	ObjectReference string `xml:"ObjectReference,attr"`
	MimeType        string `xml:"xades:MimeType"`
	Encoding        string `xml:"xades:Encoding,omitempty"`
}
