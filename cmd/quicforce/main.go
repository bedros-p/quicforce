package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"quicforce"
	)

	var (
	url          = flag.String("u", "", "Target URL (use FUZZ as placeholder)")
	wordlist     = flag.String("w", "", "Path to wordlist file")
	method       = flag.String("X", "GET", "HTTP method")
	headers      = flag.String("H", "", "Headers (comma separated, e.g. 'Content-Type: application/json, X-Auth: FUZZ')")
	data         = flag.String("d", "", "POST data (use FUZZ as placeholder)")
	remoteAddr   = flag.String("remote-addr", "", "Override remote address (resolve name once)")
	workers      = flag.Int("t", 10, "Number of concurrent workers")
	discardBody  = flag.Bool("discard-body", true, "Discard response body")
	timeout      = flag.Duration("timeout", 10*time.Second, "Request timeout")
	pinIP        = flag.Bool("pin-ip", false, "Resolve once and use the first IP for all subsequent requests")
	)

	func main() {
	flag.Parse()

	if *url == "" {
		fmt.Println("Usage: quicforce -u <url> [-w <wordlist>] [options]")
		flag.PrintDefaults()
		os.Exit(1)
	}

	client := quicforce.NewClient()
	client.PinToFirstIP = *pinIP

	var payloads []string
	if *wordlist != "" {
		file, err := os.Open(*wordlist)
		if err != nil {
			log.Fatalf("Failed to open wordlist: %v", err)
		}
		defer file.Close()
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			payloads = append(payloads, scanner.Text())
		}
	} else {
		payloads = append(payloads, "")
	}

	payloadChan := make(chan string)
	var wg sync.WaitGroup

	fmt.Printf("Starting quicforce with %d workers\n", *workers)
	fmt.Printf("Method: %s, URL: %s\n", *method, *url)

	for i := 0; i < *workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for payload := range payloadChan {
				executeRequest(client, payload)
			}
		}()
	}

	for _, p := range payloads {
		payloadChan <- p
	}
	close(payloadChan)
	wg.Wait()
}

func executeRequest(client *quicforce.Client, payload string) {
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	fuzzedURL := strings.ReplaceAll(*url, "FUZZ", payload)
	fuzzedData := strings.ReplaceAll(*data, "FUZZ", payload)

	headerList := http.Header{}
	if *headers != "" {
		parts := strings.Split(*headers, ",")
		for _, part := range parts {
			kv := strings.SplitN(strings.TrimSpace(part), ":", 2)
			if len(kv) == 2 {
				key := strings.TrimSpace(kv[0])
				val := strings.ReplaceAll(strings.TrimSpace(kv[1]), "FUZZ", payload)
				headerList.Add(key, val)
			}
		}
	}

	var body io.Reader
	if fuzzedData != "" {
		body = strings.NewReader(fuzzedData)
	}

	opts := quicforce.RequestOptions{
		Method:      *method,
		URL:         fuzzedURL,
		Headers:     headerList,
		Body:        body,
		DiscardBody: *discardBody,
		RemoteAddr:  *remoteAddr,
	}

	resp, err := client.Do(ctx, opts)
	if err != nil {
		fmt.Printf("[ERROR] %s: %v\n", payload, err)
		return
	}

	fmt.Printf("[%-3d] %s (Payload: %s)\n", resp.StatusCode, fuzzedURL, payload)
}
