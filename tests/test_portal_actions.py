"""Action origin checks for portable HTTP and the local HTTPS reverse proxy."""

import unittest

from portable_secops import PortableSecOpsHandler


class ActionOriginTests(unittest.TestCase):
    def handler(self, origin="http://secops.test", peer="127.0.0.1", forwarded="", site="same-origin"):
        handler = PortableSecOpsHandler.__new__(PortableSecOpsHandler)
        handler.client_address = (peer, 12345)
        handler.headers = {"Host": "secops.test", "Origin": origin, "Sec-Fetch-Site": site,
                           "X-Forwarded-Proto": forwarded}
        return handler

    def test_portable_http_requires_matching_origin(self):
        self.assertTrue(self.handler().is_same_origin_request())
        self.assertFalse(self.handler(origin="https://secops.test").is_same_origin_request())
        self.assertFalse(self.handler(origin="http://other.test").is_same_origin_request())

    def test_https_proxy_scheme_is_trusted_only_from_loopback(self):
        self.assertTrue(self.handler(origin="https://secops.test", forwarded="https").is_same_origin_request())
        self.assertTrue(self.handler(origin="https://secops.test", peer="::1", forwarded="https").is_same_origin_request())
        self.assertFalse(self.handler(origin="https://secops.test", peer="192.0.2.10", forwarded="https").is_same_origin_request())

    def test_proxy_does_not_relax_host_or_fetch_site_checks(self):
        self.assertFalse(self.handler(origin="https://other.test", forwarded="https").is_same_origin_request())
        self.assertFalse(self.handler(origin="https://secops.test", forwarded="https", site="cross-site").is_same_origin_request())
        self.assertFalse(self.handler(origin="https://secops.test", forwarded="https,http").is_same_origin_request())


if __name__ == "__main__": unittest.main()
