# go-xades-dian

Librería Go para firma digital XAdES-EPES específica para documentos electrónicos de la DIAN Colombia.

## Características

- **XAdES-EPES**: Perfil de firma específico requerido por la DIAN
- **Certificados**: Soporte para .p12/.pfx y PEM
- **Algoritmos**: SHA-384 (default DIAN), SHA-256, SHA-512
- **Firma enveloped**: Inserción automática en UBLExtensions
- **Política DIAN**: Referencia automática a politicadefirmav2.pdf

## Instalación

```bash
go get github.com/SimpleX-Corp/go-xades-dian
```

## Uso Básico

```go
package main

import (
    "log"
    "os"

    "github.com/SimpleX-Corp/go-xades-dian"
)

func main() {
    // Cargar certificado .p12
    cert, err := xades.LoadP12("certificado.p12", "contraseña")
    if err != nil {
        log.Fatal(err)
    }

    // Leer XML a firmar (generado por go-ubl21)
    xmlData, err := os.ReadFile("factura.xml")
    if err != nil {
        log.Fatal(err)
    }

    // Firmar con opciones por defecto (SHA-384, supplier)
    signedXML, err := xades.Sign(xmlData, cert, xades.DefaultOptions())
    if err != nil {
        log.Fatal(err)
    }

    // Guardar XML firmado
    os.WriteFile("factura_firmada.xml", signedXML, 0644)
}
```

## Opciones de Firma

```go
opts := xades.Options{
    SignerRole:  xades.RoleSupplier,  // o RoleThirdParty
    Digest:      xades.SHA384,        // SHA256, SHA384, SHA512
    SigningTime: time.Now(),          // timestamp de la firma
    SignatureID: "custom-id",         // ID personalizado (opcional)
}

signedXML, err := xades.Sign(xmlData, cert, opts)
```

## Integración con go-ubl21

```go
import (
    "github.com/SimpleX-Corp/go-ubl21"
    "github.com/SimpleX-Corp/go-xades-dian"
)

// 1. Crear factura con go-ubl21
inv := ubl21.NewInvoice("SETP990000001", date, time, "COP")
// ... configurar factura ...

// 2. Generar XML (incluye placeholder para firma)
xmlData, err := inv.XML()

// 3. Firmar XML
cert, _ := xades.LoadP12("cert.p12", "pass")
signedXML, err := xades.Sign(xmlData, cert, xades.DefaultOptions())
```

## Requisitos DIAN

La DIAN requiere:

| Elemento | Valor |
|----------|-------|
| Perfil | XAdES-EPES |
| Algoritmo Digest | SHA-384 |
| Algoritmo Firma | RSA-SHA256 o RSA-SHA384 |
| Política | politicadefirmav2.pdf |
| SignerRole | supplier |

## Estructura de la Firma

```xml
<ext:UBLExtension>
  <ext:ExtensionContent>
    <ds:Signature Id="Signature-...">
      <ds:SignedInfo>
        <ds:CanonicalizationMethod Algorithm="..."/>
        <ds:SignatureMethod Algorithm="..."/>
        <ds:Reference URI="">...</ds:Reference>
        <ds:Reference URI="#KeyInfo">...</ds:Reference>
        <ds:Reference URI="#SignedProperties">...</ds:Reference>
      </ds:SignedInfo>
      <ds:SignatureValue>...</ds:SignatureValue>
      <ds:KeyInfo>
        <ds:X509Data>
          <ds:X509Certificate>...</ds:X509Certificate>
        </ds:X509Data>
      </ds:KeyInfo>
      <ds:Object>
        <xades:QualifyingProperties>
          <xades:SignedProperties>
            <xades:SignedSignatureProperties>
              <xades:SigningTime>...</xades:SigningTime>
              <xades:SigningCertificate>...</xades:SigningCertificate>
              <xades:SignaturePolicyIdentifier>...</xades:SignaturePolicyIdentifier>
              <xades:SignerRole>...</xades:SignerRole>
            </xades:SignedSignatureProperties>
          </xades:SignedProperties>
        </xades:QualifyingProperties>
      </ds:Object>
    </ds:Signature>
  </ext:ExtensionContent>
</ext:UBLExtension>
```

## Estado

✅ **Funcional** - La firma XAdES-EPES está implementada y probada.

### Implementado

- [x] Carga de certificados .p12/.pfx y PEM
- [x] Generación de firma XAdES-EPES
- [x] Canonicalización C14N (exclusiva)
- [x] SignedProperties con política DIAN
- [x] Inserción de firma en UBLExtensions
- [x] Soporte SHA-256, SHA-384, SHA-512
- [x] Tests con certificados auto-generados

### TODO

- [ ] Verificación de firma (`Verify()`)
- [ ] Tests con certificados reales DIAN
- [ ] Soporte para cadena de certificados
- [ ] Timestamps (RFC 3161)

## Licencia

MIT

## Referencias

- [Anexo Técnico DIAN v1.9](https://www.dian.gov.co/)
- [ETSI TS 101 903 (XAdES)](https://www.etsi.org/)
- [W3C XML Signature](https://www.w3.org/TR/xmldsig-core1/)
