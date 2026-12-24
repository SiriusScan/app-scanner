package scribe

import "strings"

// capabilityReasons are the codes modules pass through from scanner and SDK
// capabilities instead of spelling them out in their own source. A code
// missing here is only shown as "unspecified", never lost from the counts.
var capabilityReasons = func() map[string]bool {
	codes := map[string]bool{}
	for _, list := range []string{
		// mail.go
		`capabilities_rejected greeting_eof greeting_incomplete greeting_preauth greeting_rejected
		greeting_timeout unrecognized_protocol`,
		// smb.go
		`empty_frame empty_response frame_too_large invalid_encryption_context invalid_negotiate_contexts
		invalid_negotiate_structure_size invalid_netbios_header invalid_preauth_integrity_context
		invalid_security_buffer invalid_security_mode invalid_signing_context invalid_smb2_header
		message_id_mismatch missing_response_flag smb2_error_status truncated_negotiate_body
		truncated_negotiate_context truncated_netbios_header truncated_response truncated_security_buffer
		truncated_smb2_header unexpected_async_header unexpected_chained_command unexpected_smb1_response
		unexpected_smb2_command unexpected_wildcard_dialect unknown_encryption_cipher
		unsupported_preauth_hash`,
		// ssh.go
		`malformed_kexinit`,
		// xmpp.go
		`depth_limit_exceeded malformed_xml read_error read_timeout response_exceeds_limit
		stream_closed_before_features stream_error token_limit_exceeded truncated_xml
		unexpected_stream_element xml_directive_forbidden xml_procinst_forbidden`,
		// vmware.go
		`http_redirect http_status_not_ok missing_about non_xml_content_type response_too_large soap_fault
		xml_parse_error`,
		// dns_dnssec.go
		`anchor_mismatch clock_uncertain dnskey_cname_present dnskey_empty dnskey_non_noerror
		dnskey_not_authoritative dnskey_not_validated dnskey_unexpected_answers dnskey_unsigned expired
		no_verified_trusted_signature not_yet_valid out_of_window rrset_cname_present rrset_empty
		rrset_non_noerror rrset_not_authoritative rrset_truncated rrset_unexpected_answers rrset_unsigned
		unsupported_algorithm`,
	} {
		for _, code := range strings.Fields(list) {
			codes[code] = true
		}
	}
	return codes
}()
