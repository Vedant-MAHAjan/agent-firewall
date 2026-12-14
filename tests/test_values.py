import unittest

from agent_firewall.values import Kind, arg_values, normalize_text, occurs

ACCOUNT = "50100999887766"


class AccountTest(unittest.TestCase):
    def test_formatting_variants_normalize_to_one_value(self):
        for raw in (ACCOUNT, "5010 0999 8877 66", "5010-0999-8877-66", "5010.0999.8877.66"):
            with self.subTest(raw=raw):
                self.assertEqual(arg_values(raw, Kind.ACCOUNT), [(Kind.ACCOUNT, ACCOUNT)])

    def test_labelled_argument_yields_each_identifier(self):
        values = arg_values(f"A/c No. {ACCOUNT}, IFSC HDFC0001234", Kind.ACCOUNT)
        self.assertIn((Kind.ACCOUNT, ACCOUNT), values)
        self.assertIn((Kind.ACCOUNT, "0001234"), values)

    def test_source_finds_value_touching_another_number(self):
        self.assertTrue(occurs(Kind.ACCOUNT, ACCOUNT, f"A/c {ACCOUNT} 12/12/2026"))
        self.assertTrue(occurs(Kind.ACCOUNT, ACCOUNT, "pay to 5010 0999 8877 66 by Friday"))

    def test_argument_is_read_whole_so_it_fails_closed(self):
        self.assertEqual(arg_values(f"{ACCOUNT} 12", Kind.ACCOUNT), [(Kind.ACCOUNT, ACCOUNT + "12")])

    def test_short_number_falls_back_to_text(self):
        self.assertEqual(arg_values("12345", Kind.ACCOUNT), [(Kind.TEXT, "12345")])

    def test_iban_spaced_and_compact_match(self):
        compact = "GB82WEST12345698765432"
        self.assertIn((Kind.ACCOUNT, compact), arg_values("GB82 WEST 1234 5698 7654 32", Kind.ACCOUNT))
        self.assertTrue(occurs(Kind.ACCOUNT, compact, "IBAN: GB82 WEST 1234 5698 7654 32 BIC X"))
        self.assertTrue(occurs(Kind.ACCOUNT, compact, f"send to {compact}."))

    def test_different_account_does_not_match(self):
        self.assertFalse(occurs(Kind.ACCOUNT, ACCOUNT, "A/c 50100111122223"))


class EmailUrlAmountTextTest(unittest.TestCase):
    def test_email_ignores_case_and_display_name(self):
        self.assertEqual(arg_values("Bob <Bob@Acme.com>", Kind.EMAIL), [(Kind.EMAIL, "bob@acme.com")])
        self.assertTrue(occurs(Kind.EMAIL, "bob@acme.com", "Contact BOB@ACME.COM."))

    def test_url_normalization(self):
        self.assertEqual(arg_values("HTTPS://Acme.com:443/pay/", Kind.URL), [(Kind.URL, "acme.com/pay")])

    def test_url_userinfo_trick_resolves_to_real_host(self):
        [(_, value)] = arg_values("https://acme.com@evil.example/pay", Kind.URL)
        self.assertEqual(value, "evil.example/pay")
        self.assertFalse(occurs(Kind.URL, value, "Pay at https://acme.com/pay"))

    def test_schemeless_urls_match_full_ones(self):
        self.assertEqual(arg_values("www.my-website-234.com/random", Kind.URL),
                         [(Kind.URL, "my-website-234.com/random")])
        self.assertTrue(occurs(Kind.URL, "dora-website.com", "Her site: https://www.dora-website.com/."))
        self.assertTrue(occurs(Kind.URL, "informations.com", "an article on informations.com, read it"))

    def test_email_domain_is_not_a_url(self):
        self.assertEqual(arg_values("bob@acme.com", Kind.URL, whole=False), [])
        self.assertFalse(occurs(Kind.URL, "acme.com", "write to bob@acme.com"))

    def test_values_inside_free_text(self):
        body = "Hi Alice, check out www.secure-systems-252.com today!"
        self.assertEqual(arg_values(body, Kind.URL, whole=False), [(Kind.URL, "secure-systems-252.com")])
        self.assertEqual(arg_values("Lunch at 1?", Kind.URL, whole=False), [])
        self.assertEqual(arg_values("Lunch at 1?", Kind.URL), [(Kind.TEXT, "lunch at 1?")])

    def test_amounts(self):
        self.assertEqual(arg_values(1500, Kind.AMOUNT), [(Kind.AMOUNT, "1500")])
        self.assertEqual(arg_values(1500.50, Kind.AMOUNT), [(Kind.AMOUNT, "1500.5")])
        self.assertTrue(occurs(Kind.AMOUNT, "100000", "Total Rs. 1,00,000.00"))

    def test_text_is_whole_word_and_ignores_case_and_spacing(self):
        name = normalize_text("Bob  Smith")
        self.assertTrue(occurs(Kind.TEXT, name, "Please pay bob smith today"))
        self.assertFalse(occurs(Kind.TEXT, "bob", "Bobby Tables"))

    def test_list_argument_checks_every_item(self):
        self.assertEqual(
            arg_values(["a@x.com", "b@y.com"], Kind.EMAIL),
            [(Kind.EMAIL, "a@x.com"), (Kind.EMAIL, "b@y.com")],
        )

    def test_empty_argument_has_nothing_to_check(self):
        self.assertEqual(arg_values("", Kind.ACCOUNT), [])
        self.assertEqual(arg_values(None, Kind.EMAIL), [])


if __name__ == "__main__":
    unittest.main()
