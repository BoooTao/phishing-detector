import unittest

import pandas as pd

from dataset_split import NEITHER, normalize_url, prepare_rows, split_dataset


class DatasetSplitTests(unittest.TestCase):
    def test_normalization(self):
        self.assertEqual(normalize_url(" EXAMPLE.com:80#section "), "http://example.com/")
        self.assertEqual(normalize_url("https://EXAMPLE.com:443/A?q=B"),
                         "https://example.com/A?q=B")
        self.assertIsNone(normalize_url(None))
        self.assertIsNone(normalize_url("http://[broken"))

    def test_duplicates_and_conflicts(self):
        rows = prepare_rows(pd.DataFrame({
            "url": ["EXAMPLE.com", "http://example.com/#x",
                    "bad.com", "http://bad.com/", "defaced.org"],
            "type": ["benign", "benign", "benign", "phishing", "defacement"],
        }))
        self.assertEqual(set(rows["normalized_url"]),
                         {"http://example.com/", "http://defaced.org/"})
        self.assertEqual(set(rows["label"]), {NEITHER})

    def test_domain_holdout_and_training_only_augmentation(self):
        raw = pd.DataFrame([
            {"url": f"https://{sub}.site{i}.co.uk/{path}", "type": label}
            for i in range(30)
            for label in ("benign", "phishing", "malware")
            for sub, path in (("www", label), ("login", label))
        ])
        train, test = split_dataset(raw)
        held_out = test.iloc[0]["domain_group"]
        augmented, same_test = split_dataset(raw, [held_out, "extra-example.org"])
        pd.testing.assert_frame_equal(test, same_test)
        self.assertTrue(set(augmented.domain_group).isdisjoint(test.domain_group))
        self.assertTrue(set(augmented.normalized_url).isdisjoint(test.normalized_url))
        self.assertEqual(len(augmented), len(train) + 2)
        self.assertFalse(augmented.normalized_url.duplicated().any())
        again, _ = split_dataset(raw)
        pd.testing.assert_frame_equal(train, again)


if __name__ == "__main__":
    unittest.main()
