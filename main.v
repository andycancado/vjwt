module main

import os
import cli
import time
import x.json2
import jwt

fn main() {
	mut app := cli.Command{
		name:        'vjwt'
		description: 'A V-based JWT CLI tool'
		version:     '0.1.0'
		posix_mode:  true
	}

	mut encode_cmd := cli.Command{
		name:        'encode'
		description: 'Encode new JWTs'
		usage:       '[JSON]'
		execute:     encode_func
	}

	encode_cmd.add_flag(cli.Flag{
		name:        'secret'
		abbrev:      'S'
		flag:        .string
		description: 'the key to sign the JWT with (secret for HS256, private key PEM for RS256/ES256)'
	})

	encode_cmd.add_flag(cli.Flag{
		name:          'alg'
		abbrev:        'A'
		flag:          .string
		description:   'the algorithm to use for signing the JWT'
		default_value: ['HS256']
	})

	encode_cmd.add_flag(cli.Flag{
		name:        'kid'
		abbrev:      'k'
		flag:        .string
		description: 'the kid to place in the header'
	})

	encode_cmd.add_flag(cli.Flag{
		name:          'typ'
		abbrev:        't'
		flag:          .string
		description:   'the type of token being encoded'
		default_value: ['JWT']
	})

	encode_cmd.add_flag(cli.Flag{
		name:        'iss'
		abbrev:      'i'
		flag:        .string
		description: 'the issuer of the token'
	})

	encode_cmd.add_flag(cli.Flag{
		name:        'sub'
		abbrev:      's'
		flag:        .string
		description: 'the subject of the token'
	})

	encode_cmd.add_flag(cli.Flag{
		name:        'aud'
		abbrev:      'a'
		flag:        .string
		description: 'the audience of the token'
	})

	encode_cmd.add_flag(cli.Flag{
		name:        'exp'
		abbrev:      'e'
		flag:        .int
		description: 'the time the token should expire, in seconds'
	})

	encode_cmd.add_flag(cli.Flag{
		name:        'nbf'
		abbrev:      'n'
		flag:        .int
		description: 'the time the JWT should become valid, in seconds'
	})

	encode_cmd.add_flag(cli.Flag{
		name:        'jti'
		flag:        .string
		description: 'the jwt id of the token'
	})

	encode_cmd.add_flag(cli.Flag{
		name:        'no-iat'
		flag:        .bool
		description: 'prevent an iat claim from being automatically added'
	})

	encode_cmd.add_flag(cli.Flag{
		name:        'no-typ'
		flag:        .bool
		description: 'prevent typ from being added to the header'
	})

	app.add_command(encode_cmd)

	mut decode_cmd := cli.Command{
		name:        'decode'
		description: 'Decode and verify JWTs'
		usage:       '<token> [secret]'
		execute:     decode_func
	}

	decode_cmd.add_flag(cli.Flag{
		name:        'secret'
		abbrev:      'S'
		flag:        .string
		description: 'the key to verify the JWT with (secret for HS256, public key PEM for RS256/ES256)'
	})

	decode_cmd.add_flag(cli.Flag{
		name:        'ignore-exp'
		flag:        .bool
		description: 'ignore expiration check'
	})

	decode_cmd.add_flag(cli.Flag{
		name:        'ignore-nbf'
		flag:        .bool
		description: 'ignore not-before check'
	})

	app.add_command(decode_cmd)

	app.setup()
	app.parse(os.args)
}

fn encode_func(cmd cli.Command) ! {
	secret := cmd.flags.get_string('secret') or { '' }

	mut header := jwt.JwtHeader{
		alg: cmd.flags.get_string('alg') or { 'HS256' }
		typ: if cmd.flags.get_bool('no-typ') or { false } { '' } else { cmd.flags.get_string('typ') or {
				'JWT'} }
		kid: cmd.flags.get_string('kid') or { '' }
	}

	mut payload := map[string]json2.Any{}

	if cmd.args.len > 0 {
		payload_any := json2.decode[json2.Any](cmd.args[0]) or {
			return error('Invalid JSON payload: ${err}')
		}
		if payload_any !is map[string]json2.Any {
			return error('Payload must be a JSON object')
		}
		as_map := payload_any.as_map()
		for k, v in as_map {
			payload[k] = v
		}
	}

	if iss := cmd.flags.get_string('iss') {
		if iss != '' {
			payload['iss'] = iss
		}
	}
	if sub := cmd.flags.get_string('sub') {
		if sub != '' {
			payload['sub'] = sub
		}
	}
	if aud := cmd.flags.get_string('aud') {
		if aud != '' {
			payload['aud'] = aud
		}
	}
	if jti := cmd.flags.get_string('jti') {
		if jti != '' {
			payload['jti'] = jti
		}
	}

	if exp := cmd.flags.get_int('exp') {
		if exp != 0 {
			payload['exp'] = exp
		}
	}
	if nbf := cmd.flags.get_int('nbf') {
		if nbf != 0 {
			payload['nbf'] = nbf
		}
	}

	if !(cmd.flags.get_bool('no-iat') or { false }) {
		payload['iat'] = int(time.now().unix())
	}

	token := jwt.encode(header, payload, secret) or { return error('Encoding failed: ${err}') }
	println(token)
}

fn decode_func(cmd cli.Command) ! {
	if cmd.args.len < 1 {
		return error('Usage: vjwt decode <token> [secret]')
	}
	token := cmd.args[0]
	mut secret := cmd.flags.get_string('secret') or { '' }
	if secret == '' && cmd.args.len > 1 {
		secret = cmd.args[1]
	}

	ignore_exp := cmd.flags.get_bool('ignore-exp') or { false }
	ignore_nbf := cmd.flags.get_bool('ignore-nbf') or { false }

	result := jwt.decode(token, secret, jwt.VerifyOptions{
		validate_exp: !ignore_exp
		validate_nbf: !ignore_nbf
	}) or { return error('Decoding failed: ${err}') }

	println('Header:')
	println(jwt.pretty_print(result.header))
	println('Payload:')
	println(jwt.pretty_print(result.payload))

	if result.valid {
		alg := result.header.as_map()['alg'] or { json2.Any('unknown') }
		println('Signature Verification:')
		println('Valid (${alg.str()})')
	}
}
