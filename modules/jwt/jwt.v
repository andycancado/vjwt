module jwt

import crypto.hmac
import crypto.sha256
import encoding.base64
import x.json2
import time
import crypto.ecdsa

pub struct JwtHeader {
pub mut:
	alg string @[json: 'alg']
	typ string @[json: 'typ']
	kid string @[json: 'kid']
}

pub fn encode(header JwtHeader, payload map[string]json2.Any, key string) !string {
	header_json := json2.encode(header)
	header_b64 := base64.url_encode(header_json.bytes())

	payload_json := json2.encode(payload)
	payload_b64 := base64.url_encode(payload_json.bytes())

	signing_input := '${header_b64}.${payload_b64}'

	mut signature := []u8{}
	match header.alg {
		'HS256' {
			signature = hmac.new(key.bytes(), signing_input.bytes(), sha256.sum, sha256.block_size)
		}
		'EdDSA' {
			mut pvkey := ecdsa.privkey_from_string(key) or {
				return error('Invalid private key for EdDSA: ${err}')
			}
			defer {
				pvkey.free()
			}

			message_tobe_signed := signing_input.bytes()
			signature = pvkey.sign(message_tobe_signed)!
		}
		'none' {
			// No signature
		}
		else {
			return error('Unsupported algorithm for signing: ${header.alg}')
		}
	}
	signature_b64 := if header.alg == 'none' { '' } else { base64.url_encode(signature) }

	return '${signing_input}.${signature_b64}'
}

pub struct DecodeResult {
pub:
	header  json2.Any
	payload json2.Any
	valid   bool
}

pub struct VerifyOptions {
pub:
	validate_exp bool = true
	validate_nbf bool = true
	leeway       i64
}

pub fn decode(token string, verification_key string, options VerifyOptions) !DecodeResult {
	parts := token.split('.')
	if parts.len != 3 {
		return error('Invalid token format: expected 3 parts')
	}

	header_str := base64.url_decode_str(parts[0])
	payload_str := base64.url_decode_str(parts[1])

	header := json2.decode[json2.Any](header_str) or { return error('Invalid header JSON: ${err}') }
	payload := json2.decode[json2.Any](payload_str) or {
		return error('Invalid payload JSON: ${err}')
	}

	alg := header.as_map()['alg'] or { return error('Missing alg in header') }
	alg_str := alg.str()

	mut valid := false

	if verification_key != '' || alg_str == 'none' {
		signing_input := '${parts[0]}.${parts[1]}'
		match alg_str {
			'HS256' {
				signature_mirror := hmac.new(verification_key.bytes(), signing_input.bytes(),
					sha256.sum, sha256.block_size)
				signature_from_token := base64.url_decode(parts[2])
				if !hmac.equal(signature_from_token, signature_mirror) {
					return error('Signature validation failed')
				}
			}
			'EdDSA' {
				signature_from_token := base64.url_decode(parts[2])
				mut pub_key := ecdsa.pubkey_from_string(verification_key) or {
					return error('Invalid public key: ${err}')
				}
				defer { pub_key.free() }

				if !pub_key.verify(signing_input.bytes(), signature_from_token) or { false } {
					return error('Signature validation failed')
				}
			}
			'none' {
				if parts[2] != '' {
					return error('Signature must be empty for algorithm "none"')
				}
			}
			else {
				return error('Unsupported algorithm for verification: ${alg_str}')
			}
		}
		valid = true

		if options.validate_exp || options.validate_nbf {
			now := time.now().unix()
			payload_map := payload.as_map()

			if options.validate_exp {
				if exp_any := payload_map['exp'] {
					exp := any_to_i64(exp_any)
					if now > exp + options.leeway {
						return error('Token expired (exp: ${exp}, now: ${now})')
					}
				}
			}

			if options.validate_nbf {
				if nbf_any := payload_map['nbf'] {
					nbf := any_to_i64(nbf_any)
					if now < nbf - options.leeway {
						return error('Token not yet valid (nbf: ${nbf}, now: ${now})')
					}
				}
			}
		}
	}

	return DecodeResult{
		header:  header
		payload: payload
		valid:   valid
	}
}

fn any_to_i64(val json2.Any) i64 {
	return match val {
		f64 { i64(val) }
		int { i64(val) }
		i64 { val }
		string { val.i64() }
		else { 0 }
	}
}

pub fn pretty_print(val json2.Any) string {
	return json2.encode(val, prettify: true)
}
