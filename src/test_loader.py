"""一些单元测试用例，用于证明规则不会扫字面量的场景。"""
import yaml


def test_safe_literal():
    # 字面量输入不是外部数据，不应被命中
    result = yaml.load("version: 1\nname: demo")
    assert result["version"] == 1


def test_dump_api_unaffected():
    # yaml.dump 不是 yaml.load，不该被命中
    payload = {"a": 1}
    assert "a:" in yaml.dump(payload)
