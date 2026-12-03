import pytest

from ciphrakey import PhyData, PhyLedDriver, PhyLedOrder


def test_round_trip_preserves_unedited_phy_fields_and_record_order():
    raw = bytes.fromhex("7300 0C020302 0501C0 06020002 0A0480000401 0B0197 7302FF01")
    original = PhyData.parse(raw)

    assert original.led_driver == PhyLedDriver.WS2812
    assert original.led_order == PhyLedOrder.GRB
    assert original.enabled_curves == 0x80000401
    assert original.enabled_usb_itf == 0x97
    assert original.serialize() == raw

    changed = original.copy()
    changed.led_brightness = 32
    assert changed.serialize() == bytes.fromhex("7300 0C020302 050120 06020002 0A0480000401 0B0197 7302FF01")
    assert original.serialize() == raw


def test_legacy_profile_preserves_missing_fields_and_unterminated_product_name():
    raw = bytes.fromhex("0C0103 0903414243")
    profile = PhyData.parse(raw)
    assert profile.led_order is None
    assert profile.enabled_usb_itf is None
    assert profile.usb_product == "ABC"
    assert profile.serialize() == raw

    profile.led_brightness = 0
    assert profile.serialize() == raw + bytes.fromhex("050100")
    profile.led_brightness = None
    assert profile.serialize() == raw


def test_copy_preserves_vidpid_and_can_change_vid():
    raw = bytes.fromhex("000410500407 06020000")
    original = PhyData.parse(raw)
    changed = original.copy()

    changed.vid = 0x1234

    assert changed.serialize() == bytes.fromhex("000412340407 06020000")
    assert original.serialize() == raw


@pytest.mark.parametrize("data", ["", "05", "0501", "05020001", "0C00", "050100050101"])
def test_malformed_profiles_are_rejected(data):
    with pytest.raises(ValueError):
        PhyData.parse(bytes.fromhex(data))


@pytest.mark.parametrize("brightness", [-1, 256, True, 1.0])
def test_brightness_is_validated_without_numeric_coercion(brightness):
    profile = PhyData.parse(bytes.fromhex("050101"))
    profile.led_brightness = brightness
    with pytest.raises(ValueError, match="led_brightness"):
        profile.serialize()
