"""Email triage evidence boundaries, non-verdicts and MIME/header handling."""
import json
import unittest
from unittest.mock import patch
from bec_analysis import analyze, MAX_EMAIL


def message(body='Hello, the meeting is at 10.', headers='', sender='Accounts <accounts@vendor.com>', subject='Meeting'):
    return f'From: {sender}\nTo: finance@company.com\nSubject: {subject}\n{headers}\n{body}'


def run(raw, expected='vendor.com', gateway=''):
    return analyze({'rawEmail': raw, 'expectedDomain': expected, 'gateway': gateway})


class BECTests(unittest.TestCase):
    def test_payment_redirection_and_reply_mismatch_have_evidence_without_definitive_verdict(self):
        raw = message('Urgent. Please use our new bank account and send the funds immediately. Do not call.', 'Reply-To: billing@other-vendor.com\n', sender='Accounts <billing@vend0r.com>')
        data = run(raw)
        self.assertEqual(data['priority'], 'high')
        self.assertTrue({'reply-domain','expected-domain','bank-change','payment','urgency','secrecy'} <= {row['id'] for row in data['findings']})
        self.assertIn('not a verdict', data['notice']); self.assertNotIn('rawEmail', data)
        self.assertEqual(next(row for row in data['findings'] if row['id']=='bank-change')['evidence'], 'new bank account')

    def test_benign_message_is_limited_not_safe_and_subdomains_match_boundary(self):
        data = run(message(sender='Accounts <accounts@mail.vendor.com>'))
        self.assertEqual(data['priority'],'limited'); self.assertEqual(data['findings'],[])
        data = run(message(sender='Accounts <accounts@notvendor.com>'))
        self.assertIn('expected-domain',{row['id'] for row in data['findings']})
        self.assertTrue(any('English' in gap for gap in data['gaps']))

    def test_authentication_values_are_reported_unverified_and_do_not_cancel_content_findings(self):
        headers='Authentication-Results: mx.company.com; spf=pass smtp.mailfrom=vendor.com; dkim=pass header.d=vendor.com; dmarc=pass header.from=vendor.com\n'
        data=run(message('Use the new bank account.',headers),gateway='mx.company.com')
        self.assertEqual(data['priority'],'high'); self.assertTrue(data['authentication'][0]['selectedGateway'])
        self.assertEqual(data['authentication'][0]['methods'],{'spf':['pass'],'dkim':['pass'],'dmarc':['pass']})
        self.assertTrue(any('not independently validated' in gap for gap in data['gaps']))
        # A copied authentication-failure claim alone is not a verdict or a verified result.
        failure=run(message(headers='Authentication-Results: forged.example; dmarc=fail\n'))
        self.assertEqual(failure['priority'],'limited')

    def test_auth_parser_does_not_treat_comment_or_quoted_reason_as_result(self):
        header='Authentication-Results: mx.company.com; dmarc=fail (dkim=pass; spf=pass); x-dkim=pass; reason="; spf=pass"; dkim=fail; dkim=pass\n'
        data=run(message(headers=header)); methods=data['authentication'][0]['methods']
        self.assertEqual(methods['dmarc'],['fail']); self.assertEqual(methods['spf'],[]); self.assertEqual(methods['dkim'],['fail','pass'])

    def test_missing_headers_expected_domain_body_and_gateway_have_coverage_gaps(self):
        data=run('Subject: Header only\n\n',expected='',gateway='mx.company.com')
        for phrase in ['single valid From','No expected','No Authentication','gateway was not found','No supported text body']:
            self.assertTrue(any(phrase in gap for gap in data['gaps']),phrase)
        self.assertEqual(data['priority'],'limited')

    def test_ambiguous_from_duplicates_and_displayed_address_do_not_get_silently_trusted(self):
        data=run(message(headers='From: second@vendor.com\n'))
        self.assertIn('duplicate-from',{row['id'] for row in data['findings']}); self.assertTrue(any('single valid From' in gap for gap in data['gaps']))
        data=run(message(sender='"ceo@company.com" <someone@vendor.com>'))
        self.assertIn('display-address',{row['id'] for row in data['findings']})

    def test_html_is_parsed_as_text_links_are_defanged_and_paths_tokens_not_retained(self):
        body='<html><script>send your password</script><img src="https://tracker.example/pixel"><a href="https://user:secret-value@destination.example/private?token=secret-token">https://vendor.com/login</a></html>'
        raw=message(body,'Content-Type: text/html; charset=utf-8\n')
        with patch('urllib.request.urlopen') as network:
            data=run(raw)
        network.assert_not_called(); output=json.dumps(data)
        self.assertIn('hxxps://destination[.]example',output)
        self.assertEqual(len(data['indicators']),1)
        self.assertIn('link-label-0',{row['id'] for row in data['findings']})
        self.assertIn('link-userinfo-0',{row['id'] for row in data['findings']})
        for value in ['secret-value','secret-token','/private','<script>','tracker.example','send your password']:
            self.assertNotIn(value,output)
        self.assertNotIn('credentials',{row['id'] for row in data['findings']})

    def test_attachments_and_attached_messages_are_not_analyzed_as_primary_body(self):
        raw='''From: accounts@vendor.com
Subject: Document
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="part"

--part
Content-Type: text/plain

Hello, meeting at 10.
--part
Content-Type: message/rfc822
Content-Disposition: attachment; filename="forwarded.eml"

From: attacker@evil.example
Subject: New bank account

send your password
--part
Content-Type: application/octet-stream
Content-Disposition: attachment; filename="invoice.exe"
Content-Transfer-Encoding: base64

c2VuZCB5b3VyIHBhc3N3b3Jk
--part--
'''
        data=run(raw)
        self.assertEqual(data['priority'],'limited'); self.assertEqual({row['name'] for row in data['attachments']},{'forwarded.eml','invoice.exe'})
        self.assertNotIn('credentials',{row['id'] for row in data['findings']}); self.assertNotIn('bank-change',{row['id'] for row in data['findings']})

    def test_bad_inputs_and_limits_are_rejected_without_network(self):
        with patch('urllib.request.urlopen') as network:
            for payload in [None, {}, {'rawEmail':'a'}, {'rawEmail':'','expectedDomain':'','gateway':''}, {'rawEmail':'x\x00','expectedDomain':'','gateway':''}, {'rawEmail':'x'*(MAX_EMAIL+1),'expectedDomain':'','gateway':''}, {'rawEmail':message(),'expectedDomain':'https://vendor.com/','gateway':''}, {'rawEmail':message(),'expectedDomain':[],'gateway':''}, {'rawEmail':'Subject: '+'x'*65536+'\n\ntext','expectedDomain':'','gateway':''}]:
                with self.subTest(payload=str(payload)[:100]),self.assertRaises(ValueError):analyze(payload)
            network.assert_not_called()

    def test_truncated_body_and_mime_limits_are_visible(self):
        data=run(message('normal text\n'*10000))
        self.assertTrue(any('truncated' in gap for gap in data['gaps']))
        parts=''.join('--x\nContent-Type: text/plain\n\nNormal\n' for _ in range(120))
        raw='From: a@vendor.com\nContent-Type: multipart/mixed; boundary=x\n\n'+parts+'--x--\n'
        data=run(raw)
        self.assertTrue(any('truncated' in gap for gap in data['gaps']))


if __name__=='__main__':unittest.main()
