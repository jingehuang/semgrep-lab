"""模拟 Web 后端：从用户输入加载 YAML 配置。"""
import yaml
from flask import Flask, request

app = Flask(__name__)


@app.route("/config", methods=["POST"])
def upload_config():
    raw = request.data
    # 坏味道：直接 yaml.load，攻击者可构造 !!python/object/apply:os.system 执行命令
    config = yaml.load(raw)
    return {"loaded": list(config.keys())}


@app.route("/preview", methods=["POST"])
def preview_config():
    raw = request.form["yaml"]
    # 坏味道：FullLoader 在 PyYAML < 5.4 下仍可 RCE
    return yaml.load(raw, Loader=yaml.FullLoader)
