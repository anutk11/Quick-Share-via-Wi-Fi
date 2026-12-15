from network_manager import NetworkManager, generate_key, is_valid_key, is_valid_ssid


def test_hosted_network_commands_use_netsh_fallback():
    manager = NetworkManager("TestHost")
    commands = manager._build_hosted_network_commands()
    assert commands[0][0:4] == ["netsh", "wlan", "set", "hostednetwork"]
    assert any(part.startswith("ssid=") for part in commands[0])
    assert any(part.startswith("key=") for part in commands[0])
    assert commands[1][:3] == ["netsh", "wlan", "start"]


def test_default_key_is_random_not_shared():
    assert NetworkManager().default_key != NetworkManager().default_key
    assert is_valid_key(generate_key())


def test_credentials_validation_blocks_cmd_injection():
    assert is_valid_ssid("ישיבת אור 1") and is_valid_ssid("YeshivaConnect-AB12")
    assert not is_valid_ssid('x" & del *') and not is_valid_ssid('a' * 33)
    assert not is_valid_key('short') and not is_valid_key('abc&calc.exe') and not is_valid_key('has space1')
    m = NetworkManager("Good", "GoodKey123")
    m.set_credentials('evil" & calc', 'bad&key"')
    assert (m.default_ssid, m.default_key) == ("Good", "GoodKey123")
