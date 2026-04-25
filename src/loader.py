"""模拟构建脚本：从用户或 CI 输入加载配置。"""
import sys
import yaml


def load_build_config(path):
    with open(path) as f:
        # 坏味道：默认 Loader，供应链攻击可通过配置文件 RCE
        return yaml.load(f)


def load_pipeline(path):
    with open(path) as f:
        # 坏味道：UnsafeLoader 名字就说明了
        return yaml.load(f, Loader=yaml.UnsafeLoader)


def load_settings_safely(path):
    with open(path) as f:
        # 正确写法：SafeLoader 只构造基础 Python 类型
        return yaml.load(f, Loader=yaml.SafeLoader)


def load_meta(path):
    with open(path) as f:
        # 正确写法：safe_load 是最常见推荐做法
        return yaml.safe_load(f)


if __name__ == "__main__":
    print(load_build_config(sys.argv[1]))
