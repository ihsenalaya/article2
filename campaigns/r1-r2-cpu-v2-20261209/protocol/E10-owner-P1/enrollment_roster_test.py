"""Synthetic tests for the issuer list used by the private replay."""
import unittest
from unittest.mock import patch

from enrollment_roster import bind, component_pins, index, roster
from owner import digest, wire


class Issuers(unittest.TestCase):
    def setUp(self):
        self.keys = dict(keys=[dict(kid="one"),dict(kid="two")])
        self.allowed = {k["kid"]:dict(public_key=k["kid"],entry=digest(k)) for k in self.keys["keys"]}
        self.pins = dict(gpu={"UEID":"device"},signers={"one":"one","two":"two"})

    def test_duplicates_conflicts_and_empty(self):
        for entries in ([],[{"kid":"one"},{"kid":"one"}]):
            with self.assertRaises(ValueError):
                index(dict(keys=entries))
        with self.assertRaisesRegex(ValueError,"conflicting"):
            roster(self.keys,dict(keys=[{"kid":"one","x":"changed"}]),10)

    def test_intersection(self):
        with patch("enrollment_roster.att._pub"), \
             patch("enrollment_roster.att.public_der",return_value=b"synthetic"), \
             patch("enrollment_roster.signer",return_value={"one":"one"}) as certify:
            actual = roster(self.keys,dict(keys=[{"kid":"one"},{"kid":"three"}]),10)
            self.assertEqual(actual,{"one":self.allowed["one"]})
            certify.assert_called_once()
            with self.assertRaises(ValueError):
                bind(self.pins,actual)
            self.assertEqual(bind(self.pins,self.allowed),self.pins)

    def test_missing_gpu_never_loads_issuer(self):
        with patch("enrollment_roster.signer",side_effect=AssertionError):
            for subset in ({"vm":b"vm"},{"gpu":None}):
                self.assertIs(component_pins(subset,self.pins,self.allowed,10,10),self.pins)

    def test_certificate_and_signer_substitution(self):
        for kid, keys in (("other",self.keys),("one",{"keys":[dict(kid="one",changed=True)]})):
            subset = dict(gpu=wire(dict(fixture=dict(KeyID=kid,DER=""),jwks=keys)))
            with self.assertRaises(ValueError):
                component_pins(subset,self.pins,self.allowed,10,10)

    def test_one_signer_scoped_to_presentation(self):
        subset = dict(gpu=wire(dict(fixture=dict(KeyID="one",DER=""),jwks=self.keys)))
        with patch("enrollment_roster.signer",return_value={"one":"one"}) as verify:
            result = component_pins(subset,self.pins,self.allowed,10,11)
        self.assertEqual({call.args[2] for call in verify.call_args_list},{10,11})
        self.assertEqual(result["signers"],{"one":"one"})
        self.assertEqual(result["gpu"],self.pins["gpu"])
        self.assertEqual(len(self.pins["signers"]),2)
        with self.assertRaises(ValueError):
            component_pins(subset,result,self.allowed,10,11)


if __name__ == "__main__":
    unittest.main()
