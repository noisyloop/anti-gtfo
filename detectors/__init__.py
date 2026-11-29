from detectors.base import Detector
from detectors.following import FollowingDetector
from detectors.glasses import GlassesDetector
from detectors.lingering import LingeringDetector


def default_detectors() -> list[Detector]:
    return [GlassesDetector(), LingeringDetector(), FollowingDetector()]
