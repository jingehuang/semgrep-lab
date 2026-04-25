"""测试文件：用于 semgrep --test 验证 yaml-load-unsafe 规则。

注解约定见 Semgrep 官方文档：ruleid 表示下一行必须命中，ok 表示必须不命中。
"""
import yaml


def load_from_request(request):
    data = request.body

    # ruleid: python.yaml-load-unsafe
    config = yaml.load(data)

    # ruleid: python.yaml-load-unsafe
    config = yaml.load(data, Loader=yaml.Loader)

    # ruleid: python.yaml-load-unsafe
    config = yaml.load(data, Loader=yaml.FullLoader)

    # ruleid: python.yaml-load-unsafe
    config = yaml.load(data, Loader=yaml.UnsafeLoader)

    # ruleid: python.yaml-load-unsafe
    config = yaml.load(open("cfg.yml").read())

    return config


def load_safely(request):
    data = request.body

    # ok: python.yaml-load-unsafe
    config = yaml.safe_load(data)

    # ok: python.yaml-load-unsafe
    config = yaml.load(data, Loader=yaml.SafeLoader)

    # ok: python.yaml-load-unsafe
    config = yaml.load(data, Loader=yaml.CSafeLoader)

    # ok: python.yaml-load-unsafe
    # 字面量常量不是外部输入，排除掉（否则 doctest/fixture 全报警）
    config = yaml.load("key: value")

    # ok: python.yaml-load-unsafe
    # 非 yaml.load 的 API，不应被命中
    config = yaml.dump(data)

    return config
