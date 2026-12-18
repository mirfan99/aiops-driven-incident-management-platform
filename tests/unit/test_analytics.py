import unittest
import numpy as np
from services.analytics.analytics import features, detect, forecast

class AnalyticsUnitTests(unittest.TestCase):
    def test_feature_shape_and_finite_values(self):
        values=np.array([1., 2., 2., 3., 4., 5.])
        out=features(values)
        self.assertEqual(out.shape,(len(values),4))
        self.assertTrue(np.isfinite(out).all())

    def test_detect_normal_series_returns_valid_result(self):
        rng=np.random.default_rng(3)
        values=(20+rng.normal(0,0.5,100)).tolist()
        score,z,flag=detect(values)
        self.assertTrue(np.isfinite(score))
        self.assertTrue(np.isfinite(z))
        self.assertIsInstance(flag,bool)

    def test_detect_spike_is_flagged(self):
        rng=np.random.default_rng(12)
        values=(50+rng.normal(0,0.3,100)).tolist()
        values[-3:]=[90.,95.,100.]
        score,z,flag=detect(values)
        self.assertTrue(np.isfinite(score))
        self.assertGreater(z,4.0)
        self.assertTrue(flag)

    def test_forecast_returns_requested_horizon(self):
        values=np.linspace(10,30,80)+np.random.default_rng(5).normal(0,0.2,80)
        prediction=forecast(values,steps=12)
        self.assertEqual(len(prediction),12)
        self.assertTrue(np.isfinite(prediction).all())

if __name__=='__main__': unittest.main()
