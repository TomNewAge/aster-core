package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
	"math"
	"os"
	"path/filepath"
	"strings"
	"strconv"
	"time"
)

type object = map[string]any

func readJSON(path string) (object, error) {
	data, err := os.ReadFile(path)
	if err != nil { return nil, err }
	var value object
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil { return nil, err }
	return value, nil
}

func canonical(value any) ([]byte, error) {
	// Go's encoding/json sorts string map keys. The published FEP vector uses
	// only strings, objects and safe integers; no JCS number edge cases occur.
	return json.Marshal(value)
}

func b64decode(value string) ([]byte, error) {
	if strings.Contains(value, "=") { return nil, errors.New("padding forbidden") }
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil { return nil, err }
	if base64.RawURLEncoding.EncodeToString(decoded) != value { return nil, errors.New("non-canonical base64url") }
	return decoded, nil
}

func b64encode(value []byte) string { return base64.RawURLEncoding.EncodeToString(value) }

func recordDigest(record object) (string, error) {
	bytes, err := canonical(record); if err != nil { return "", err }
	sum := sha256.Sum256(bytes)
	return b64encode(sum[:]), nil
}

func verifyJWS(token string, jwk object) (object, object, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 { return nil, nil, errors.New("compact JWS must contain three segments") }
	protected, err := b64decode(parts[0]); if err != nil { return nil, nil, err }
	payload, err := b64decode(parts[1]); if err != nil { return nil, nil, err }
	signature, err := b64decode(parts[2]); if err != nil { return nil, nil, err }
	var header, claims object
	header, err = decodeObject(protected); if err != nil { return nil, nil, err }
	claims, err = decodeObject(payload); if err != nil { return nil, nil, err }
	headerCanonical, _ := canonical(header); claimsCanonical, _ := canonical(claims)
	if string(headerCanonical) != string(protected) || string(claimsCanonical) != string(payload) {
		return nil, nil, errors.New("JWS JSON is not canonical")
	}
	if header["alg"] != "EdDSA" || header["typ"] != "ASTER-FEP-RECORD-PROOF" || header["kid"] != jwk["kid"] {
		return nil, nil, errors.New("protected header mismatch")
	}
	raw, err := b64decode(jwk["x"].(string)); if err != nil { return nil, nil, err }
	if len(raw) != ed25519.PublicKeySize { return nil, nil, errors.New("invalid Ed25519 public key length") }
	message := []byte(parts[0] + "." + parts[1])
	if !ed25519.Verify(ed25519.PublicKey(raw), message, signature) { return nil, nil, errors.New("invalid Ed25519 signature") }
	return header, claims, nil
}

func decodeObject(data []byte) (object, error) {
	var value object
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil { return nil, err }
	return value, nil
}

func safePositiveInteger(value any) bool {
	number, ok := value.(json.Number)
	if !ok { return false }
	integer, err := number.Int64()
	return err == nil && integer >= 1 && integer <= 9007199254740991
}

func validateBindings(header, claims, jwk, record object, digest string) error {
	if !safePositiveInteger(record["revision"]) { return errors.New("revision must be a positive safe JSON integer") }
	expectedHeader := object{"alg":"EdDSA", "kid":jwk["kid"], "typ":"ASTER-FEP-RECORD-PROOF"}
	h1, _ := canonical(header); h2, _ := canonical(expectedHeader)
	if string(h1) != string(h2) { return errors.New("protected header mismatch") }
	expected := object{
		"iss":"https://participant-a.example", "protocol":"aster-fep", "protocol_version":"0.2",
		"publisher_id":record["publisher"].(map[string]any)["id"], "record_digest":digest,
		"revision":record["revision"], "sub":record["id"],
	}
	iat, ok := claims["iat"].(json.Number)
	if !ok { return errors.New("iat must be a safe integer") }
	if _, err := iat.Int64(); err != nil { return errors.New("iat must be a safe integer") }
	if f, err := iat.Float64(); err != nil || math.Abs(f) > 9007199254740991 || math.Trunc(f) != f { return errors.New("iat must be a safe integer") }
	expected["iat"] = iat
	actualBytes, _ := canonical(claims); expectedBytes, _ := canonical(expected)
	if !safePositiveInteger(claims["revision"]) { return errors.New("revision must be a positive safe JSON integer") }
	if string(actualBytes) != string(expectedBytes) { return errors.New("claim set or binding mismatch") }
	return nil
}

func classifyKey(jwk any, fresh bool, at time.Time) string {
	if !fresh { return "unavailable" }
	if jwk == nil { return "unknown_key" }
	key, ok := jwk.(map[string]any); if !ok { return "invalid" }
	if key["fep_status"] == "revoked" { return "revoked_key" }
	if _, exists := key["fep_revoked_at"]; exists { return "revoked_key" }
	if key["fep_status"] != "active" && key["fep_status"] != "retired" { return "invalid" }
	beforeText, beforeOK := key["fep_not_before"].(string)
	afterText, afterOK := key["fep_not_after"].(string)
	if !beforeOK || !afterOK || !strings.HasSuffix(beforeText, "Z") || !strings.HasSuffix(afterText, "Z") { return "invalid" }
	before, e1 := time.Parse(time.RFC3339, beforeText)
	after, e2 := time.Parse(time.RFC3339, afterText)
	if e1 != nil || e2 != nil || !before.Before(after) { return "invalid" }
	if at.Before(before) || at.After(after) { return "expired_key" }
	return "valid"
}

func main() {
	root := "."
	record, err := readJSON(filepath.Join(root, "docs/protocols/examples/v0.2/record.json")); must(err)
	jwks, err := readJSON(filepath.Join(root, "docs/protocols/examples/v0.2/jwks.json")); must(err)
	envelope, err := readJSON(filepath.Join(root, "docs/protocols/examples/v0.2/proof-envelope.json")); must(err)
	keys := jwks["keys"].([]any); jwk := keys[0].(map[string]any)
	proof := envelope["proof"].(map[string]any)
	digest, err := recordDigest(record); must(err)
	header, claims, err := verifyJWS(proof["jws"].(string), jwk); must(err)
	must(validateBindings(header, claims, jwk, record, digest))
	fmt.Println("PASS: Go standard-library Ed25519 verifier accepts published FEP 0.2 proof")

	keyCorpus, err := readJSON(filepath.Join(root, "docs/protocols/examples/v0.2/conformance-key-outcomes.json")); must(err)
	at, err := time.Parse(time.RFC3339, keyCorpus["evaluation_time"].(string)); must(err)
	for _, raw := range keyCorpus["cases"].([]any) {
		test := raw.(map[string]any)
		actual := classifyKey(test["jwk"], test["fresh"].(bool), at)
		if actual != test["expected"] { panic(fmt.Sprintf("%s: expected %v, got %s", test["id"], test["expected"], actual)) }
	}
	fmt.Printf("PASS: Go matched all %d shared key-outcome cases\\n", len(keyCorpus["cases"].([]any)))

	bindingCorpus, err := readJSON(filepath.Join(root, "docs/protocols/examples/v0.2/conformance-proof-bindings.json")); must(err)
	for _, raw := range bindingCorpus["cases"].([]any) {
		test := raw.(map[string]any)
		candidateHeader := clone(header); candidateClaims := clone(claims)
		target := candidateClaims; if test["target"] == "header" { target = candidateHeader }
		if test["value"] == nil { delete(target, test["member"].(string)) } else { target[test["member"].(string)] = test["value"] }
		if validateBindings(candidateHeader, candidateClaims, jwk, record, digest) == nil {
			panic("accepted negative binding case: " + test["id"].(string))
		}
	}
	fmt.Printf("PASS: Go rejected all %d shared proof-binding cases\\n", len(bindingCorpus["cases"].([]any)))
	verifyEncodingCorpus()
}



func validateJSONUnicodeEscapes(source string) error {
	inString := false
	for i := 0; i < len(source); i++ {
		if !inString {
			if source[i] == '"' { inString = true }
			continue
		}
		if source[i] == '"' { inString = false; continue }
		if source[i] != '\\' { continue }
		i++
		if i >= len(source) { return errors.New("incomplete JSON escape") }
		if source[i] != 'u' { continue }
		if i+4 >= len(source) { return errors.New("incomplete Unicode escape") }
		code, err := strconv.ParseUint(source[i+1:i+5], 16, 16)
		if err != nil { return errors.New("invalid Unicode escape") }
		i += 4
		if code >= 0xD800 && code <= 0xDBFF {
			if i+6 >= len(source) || source[i+1] != '\\' || source[i+2] != 'u' { return errors.New("unpaired high surrogate") }
			low, lowErr := strconv.ParseUint(source[i+3:i+7], 16, 16)
			if lowErr != nil || low < 0xDC00 || low > 0xDFFF { return errors.New("invalid surrogate pair") }
			i += 6
		} else if code >= 0xDC00 && code <= 0xDFFF {
			return errors.New("unpaired low surrogate")
		}
	}
	return nil
}

func parseStrictJSON(source string) error {
	if err := validateJSONUnicodeEscapes(source); err != nil { return err }
	decoder := json.NewDecoder(strings.NewReader(source))
	decoder.UseNumber()
	var parseValue func() error
	parseValue = func() error {
		token, err := decoder.Token()
		if err != nil { return err }
		switch delimiter, ok := token.(json.Delim); {
		case ok && delimiter == '{':
			seen := map[string]bool{}
			for decoder.More() {
				keyToken, keyErr := decoder.Token()
				if keyErr != nil { return keyErr }
				key, ok := keyToken.(string)
				if !ok { return errors.New("object member name is not a string") }
				if seen[key] { return fmt.Errorf("duplicate JSON member: %s", key) }
				seen[key] = true
				if err := parseValue(); err != nil { return err }
			}
			end, err := decoder.Token()
			if err != nil || end != json.Delim('}') { return errors.New("unterminated JSON object") }
		case ok && delimiter == '[':
			for decoder.More() { if err := parseValue(); err != nil { return err } }
			end, err := decoder.Token()
			if err != nil || end != json.Delim(']') { return errors.New("unterminated JSON array") }
		case ok:
			return errors.New("unexpected JSON delimiter")
		default:
			if number, isNumber := token.(json.Number); isNumber {
				parsed, parseErr := strconv.ParseFloat(number.String(), 64)
				if parseErr != nil || math.IsInf(parsed, 0) || math.IsNaN(parsed) {
					return errors.New("non-finite or out-of-range JSON number")
				}
			}
		}
		return nil
	}
	if err := parseValue(); err != nil { return err }
	if _, err := decoder.Token(); err != io.EOF { return errors.New("trailing JSON data") }
	return nil
}

func verifyEncodingCorpus() {
	corpus, err := readJSON(filepath.Join("docs/protocols/examples/v0.2", "conformance-encoding.json"))
	must(err)
	if corpus["profile"] != "fep-record-jws-0.2" { panic("unexpected encoding corpus profile") }
	for _, raw := range corpus["cases"].([]any) {
		test := raw.(map[string]any)
		value := test["value"].(string)
		actual := "valid"
		switch test["kind"] {
		case "base64url":
			decoded, decodeErr := b64decode(value)
			if decodeErr != nil { actual = "invalid" } else if b64encode(decoded) != value { actual = "invalid" }
		case "utf8":
			decoded, decodeErr := b64decode(value)
			if decodeErr != nil || !utf8.Valid(decoded) { actual = "invalid" }
		case "json":
			if decodeErr := parseStrictJSON(value); decodeErr != nil { actual = "invalid" }
		default:
			actual = "invalid"
		}
		if actual != test["expected"] { panic(fmt.Sprintf("%s: expected %v, got %s", test["id"], test["expected"], actual)) }
	}
	fmt.Printf("PASS: Go matched all %d shared encoding and JSON edge cases\\n", len(corpus["cases"].([]any)))
}

func clone(source object) object {
	result := object{}
	for key, value := range source { result[key] = value }
	return result
}
func must(err error) { if err != nil { panic(err) } }
