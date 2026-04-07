package xades

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestLoadCapacity measures sustained throughput and calculates capacity.
func TestLoadCapacity(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping load test in short mode")
	}

	cert := generateLoadTestCertificate(t)
	defer cert.Clear()

	// Sample DIAN invoice XML
	invoiceXML := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"
         xmlns:ext="urn:oasis:names:specification:ubl:schema:xsd:CommonExtensionComponents-2"
         xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2"
         xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2"
         xmlns:sts="dian:gov:co:facturaelectronica:Structures-2-1">
  <ext:UBLExtensions>
    <ext:UBLExtension>
      <ext:ExtensionContent>
        <sts:DianExtensions>
          <sts:InvoiceControl>
            <sts:InvoiceAuthorization>18760000001</sts:InvoiceAuthorization>
          </sts:InvoiceControl>
        </sts:DianExtensions>
      </ext:ExtensionContent>
    </ext:UBLExtension>
    <ext:UBLExtension>
      <ext:ExtensionContent><!-- SIGNATURE PLACEHOLDER --></ext:ExtensionContent>
    </ext:UBLExtension>
  </ext:UBLExtensions>
  <cbc:UBLVersionID>UBL 2.1</cbc:UBLVersionID>
  <cbc:ID>SETP990000001</cbc:ID>
  <cbc:IssueDate>2024-01-15</cbc:IssueDate>
  <cbc:IssueTime>10:30:00-05:00</cbc:IssueTime>
  <cbc:InvoiceTypeCode>01</cbc:InvoiceTypeCode>
  <cac:AccountingSupplierParty>
    <cac:Party>
      <cac:PartyName><cbc:Name>EMPRESA EJEMPLO S.A.S.</cbc:Name></cac:PartyName>
    </cac:Party>
  </cac:AccountingSupplierParty>
  <cac:LegalMonetaryTotal>
    <cbc:PayableAmount currencyID="COP">1190000.00</cbc:PayableAmount>
  </cac:LegalMonetaryTotal>
</Invoice>`)

	opts := Options{
		SignerRole:  RoleSupplier,
		Digest:      SHA384,
		SigningTime: time.Now(),
	}

	numCPU := runtime.NumCPU()
	fmt.Printf("\n=== LOAD TEST RESULTS ===\n")
	fmt.Printf("CPUs disponibles: %d\n", numCPU)
	fmt.Printf("Tamaño XML: %d bytes\n\n", len(invoiceXML))

	// Test 1: Single-threaded throughput
	t.Run("SingleThreaded", func(t *testing.T) {
		start := time.Now()
		count := 0
		duration := 3 * time.Second

		for time.Since(start) < duration {
			_, err := Sign(invoiceXML, cert, opts)
			if err != nil {
				t.Fatalf("Sign failed: %v", err)
			}
			count++
		}

		elapsed := time.Since(start)
		rps := float64(count) / elapsed.Seconds()
		avgLatency := elapsed / time.Duration(count)

		fmt.Printf("Single-threaded:\n")
		fmt.Printf("  Firmas totales: %d\n", count)
		fmt.Printf("  Throughput: %.0f firmas/seg\n", rps)
		fmt.Printf("  Latencia promedio: %v\n", avgLatency)
		fmt.Printf("  Firmas/minuto: %.0f\n", rps*60)
		fmt.Printf("  Firmas/hora: %.0f\n\n", rps*3600)
	})

	// Test 2: Multi-threaded throughput (all CPUs)
	t.Run("MultiThreaded", func(t *testing.T) {
		var totalCount int64
		var wg sync.WaitGroup
		duration := 5 * time.Second
		workers := numCPU

		start := time.Now()
		stop := make(chan struct{})

		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				localCount := 0
				for {
					select {
					case <-stop:
						atomic.AddInt64(&totalCount, int64(localCount))
						return
					default:
						_, err := Sign(invoiceXML, cert, opts)
						if err != nil {
							return
						}
						localCount++
					}
				}
			}()
		}

		time.Sleep(duration)
		close(stop)
		wg.Wait()

		elapsed := time.Since(start)
		count := atomic.LoadInt64(&totalCount)
		rps := float64(count) / elapsed.Seconds()
		avgLatency := elapsed / time.Duration(count)

		fmt.Printf("Multi-threaded (%d workers):\n", workers)
		fmt.Printf("  Firmas totales: %d\n", count)
		fmt.Printf("  Throughput: %.0f firmas/seg\n", rps)
		fmt.Printf("  Latencia promedio: %v\n", avgLatency)
		fmt.Printf("  Firmas/minuto: %.0f\n", rps*60)
		fmt.Printf("  Firmas/hora: %.0f\n\n", rps*3600)
	})

	// Test 3: Burst capacity (short burst)
	t.Run("BurstCapacity", func(t *testing.T) {
		const burstSize = 1000
		workers := numCPU * 2 // Oversubscribe for burst

		var wg sync.WaitGroup
		start := time.Now()

		perWorker := burstSize / workers
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := 0; j < perWorker; j++ {
					Sign(invoiceXML, cert, opts)
				}
			}()
		}

		wg.Wait()
		elapsed := time.Since(start)
		rps := float64(burstSize) / elapsed.Seconds()

		fmt.Printf("Burst (%d firmas, %d workers):\n", burstSize, workers)
		fmt.Printf("  Tiempo total: %v\n", elapsed)
		fmt.Printf("  Throughput pico: %.0f firmas/seg\n\n", rps)
	})

	// Memory stats
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	fmt.Printf("Memoria:\n")
	fmt.Printf("  Heap en uso: %.2f MB\n", float64(m.HeapAlloc)/1024/1024)
	fmt.Printf("  Heap total: %.2f MB\n", float64(m.HeapSys)/1024/1024)
	fmt.Printf("  GC cycles: %d\n\n", m.NumGC)

	// Capacity projections
	fmt.Printf("=== PROYECCIONES DE CAPACIDAD ===\n")
	fmt.Printf("(basado en throughput multi-threaded)\n\n")
}

func generateLoadTestCertificate(t *testing.T) *Certificate {
	t.Helper()

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   "Load Test Certificate",
			Organization: []string{"Test Org"},
			Country:      []string{"CO"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}

	return &Certificate{
		PrivateKey:  privateKey,
		Certificate: cert,
	}
}
