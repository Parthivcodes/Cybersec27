"""Global isolation and local distance checks fitted only on benign records."""
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import NearestNeighbors
from sklearn.preprocessing import StandardScaler


class Novelty:
    def fit(self, baseline):
        shuffled = baseline.sample(frac=1, random_state=27)
        split = max(1, len(shuffled) // 8)
        calibration, reference = shuffled.iloc[:split], shuffled.iloc[split:]
        self.scaler = StandardScaler().fit(np.log1p(reference))
        self.neighbors = NearestNeighbors(n_neighbors=3, algorithm="kd_tree")
        self.neighbors.fit(self.scaler.transform(np.log1p(reference)))
        self.threshold = float(np.quantile(self.distance(calibration), .995))
        self.isolation = IsolationForest(contamination=.005, random_state=27).fit(baseline)
        return self

    def distance(self, values):
        scaled = self.scaler.transform(np.log1p(values))
        return self.neighbors.kneighbors(scaled)[0][:, -1]

    def predict(self, values):
        isolated = self.isolation.predict(values) == -1
        distant = self.distance(values) > self.threshold
        return np.where(isolated | distant, -1, 1)
