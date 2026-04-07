// Package xades provides XAdES-EPES digital signature functionality
// specifically designed for DIAN Colombia electronic invoicing.
//
// This library implements the XAdES-EPES signature profile as required
// by DIAN (Direccion de Impuestos y Aduanas Nacionales) for electronic
// documents including invoices, credit notes, debit notes, and events.
//
// # Features
//
//   - XAdES-EPES signature profile (DIAN specific)
//   - Support for .p12/.pfx certificates
//   - SHA-384 digest (DIAN requirement)
//   - Enveloped signature placement
//   - CUFE/CUDE calculation during signing
//   - Certificate chain validation
//
// # Signature Policy
//
// DIAN requires signatures to reference their official policy:
//
//	https://facturaelectronica.dian.gov.co/politicadefirma/v2/politicadefirmav2.pdf
//
// # Usage
//
//	// Load certificate
//	cert, err := xades.LoadP12("certificate.p12", "password")
//	if err != nil {
//	    log.Fatal(err)
//	}
//
//	// Sign XML document
//	signedXML, err := xades.Sign(xmlBytes, cert, xades.Options{
//	    SignerRole: xades.RoleSupplier,
//	})
//	if err != nil {
//	    log.Fatal(err)
//	}
//
// # References
//
//   - DIAN Technical Annex v1.9
//   - ETSI TS 101 903 (XAdES)
//   - W3C XML Signature Syntax and Processing
package xades
