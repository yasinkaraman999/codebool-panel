"""Admission envelope: host-derived with overcommit, env override."""
import provisioning


def test_env_override_wins(monkeypatch):
    monkeypatch.setenv('CONTROL_ADMISSION_RAM_MB', '9000')
    monkeypatch.setenv('CONTROL_ADMISSION_CPU_MILLIS', '7000')
    assert provisioning.admission_limits() == (9000, 7000)


def test_default_overcommits_the_host(monkeypatch):
    monkeypatch.delenv('CONTROL_ADMISSION_RAM_MB', raising=False)
    monkeypatch.delenv('CONTROL_ADMISSION_CPU_MILLIS', raising=False)
    monkeypatch.setattr(provisioning, '_host_mem_mb', lambda: 1966)   # production: 2 GB
    monkeypatch.setattr(provisioning.os, 'cpu_count', lambda: 4)
    ram, cpu = provisioning.admission_limits()
    assert (ram, cpu) == (1966 * 4, 16000)
    micro_ram, micro_cpu = provisioning.PROFILES['php']['micro']
    assert min(ram // micro_ram, cpu // micro_cpu) >= 50        # 50 idle micro sites fit


def test_floor_and_bad_values(monkeypatch):
    monkeypatch.setenv('CONTROL_ADMISSION_RAM_MB', 'abc')
    monkeypatch.setenv('CONTROL_ADMISSION_CPU_MILLIS', '0')
    monkeypatch.setattr(provisioning, '_host_mem_mb', lambda: 0)
    monkeypatch.setattr(provisioning.os, 'cpu_count', lambda: None)
    assert provisioning.admission_limits() == (512, 4000)
