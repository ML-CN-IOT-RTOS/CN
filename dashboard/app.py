import os
from flask import Flask, render_template, jsonify, request
import requests

app = Flask(__name__)

# Local all-in-one default; set RYU_CTRL_URL for a separate Ubuntu VM.
CTRL = os.environ.get("RYU_CTRL_URL", "http://100.127.129.94:8080").rstrip("/")
REQUEST_TIMEOUT = float(os.environ.get("RYU_TIMEOUT", "2.0"))
http_session = requests.Session()


# ==========================================
# Dashboard Home Page
# ==========================================

@app.route("/", methods=["GET"])
def dashboard():
    return render_template("index.html")


# ==========================================
# Helper: Get Data from Ryu Controller
# ==========================================

def get_controller_data(endpoint):

    try:
        response = http_session.get(
            f"{CTRL}/{endpoint}",
            timeout=REQUEST_TIMEOUT
        )

        response.raise_for_status()

        try:
            return jsonify(response.json())

        except ValueError:
            return jsonify({
                "success": False,
                "message": "Controller returned an invalid JSON response"
            }), 502

    except requests.Timeout:
        return jsonify({
            "success": False,
            "message": "Controller request timed out"
        }), 504

    except requests.ConnectionError:
        return jsonify({
            "success": False,
            "message": "Could not connect to Ryu Controller"
        }), 502

    except requests.RequestException as error:
        return jsonify({
            "success": False,
            "message": "Controller request failed",
            "error": str(error)
        }), 502


# ==========================================
# Ryu Controller API Proxy
# ==========================================

@app.route("/api/attack", methods=["GET"])
def get_attack():
    return get_controller_data("attack")


@app.route("/api/links", methods=["GET"])
def get_links():
    return get_controller_data("links")


@app.route("/api/features", methods=["GET"])
def get_features():
    return get_controller_data("features")


@app.route("/api/flows", methods=["GET"])
def get_flows():
    return get_controller_data("flows")


@app.route("/api/topology", methods=["GET"])
def get_topology():
    return get_controller_data("topology")


@app.route("/api/round", methods=["GET"])
def get_round():
    return get_controller_data("round")


# ==========================================
# Mitigation Configuration API
# ==========================================

@app.route("/api/config", methods=["POST"])
def update_config():

    # Read JSON request
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "success": False,
            "message": "Invalid JSON configuration data"
        }), 400

    # Extract configuration values
    detection_enabled = data.get("detection_enabled")
    mitigation_enabled = data.get("mitigation_enabled")
    mitigation_mode = data.get("mitigation_mode")
    rate_limit_pps = data.get("rate_limit_pps")

    # --------------------------------------
    # Validate Boolean Values
    # --------------------------------------

    if not isinstance(detection_enabled, bool):
        return jsonify({
            "success": False,
            "message": "detection_enabled must be a boolean"
        }), 400

    if not isinstance(mitigation_enabled, bool):
        return jsonify({
            "success": False,
            "message": "mitigation_enabled must be a boolean"
        }), 400

    # --------------------------------------
    # Validate Mitigation Mode
    # --------------------------------------

    if mitigation_mode not in ["drop", "rate_limit"]:
        return jsonify({
            "success": False,
            "message": "Invalid mitigation mode. Use drop or rate_limit."
        }), 400

    # --------------------------------------
    # Validate Rate Limit
    # --------------------------------------

    if mitigation_mode == "rate_limit":

        # bool is a subclass of int in Python,
        # so explicitly reject boolean values.
        if (
            not isinstance(rate_limit_pps, int)
            or isinstance(rate_limit_pps, bool)
            or rate_limit_pps < 1
        ):
            return jsonify({
                "success": False,
                "message": "Rate limit must be a positive integer"
            }), 400

    # --------------------------------------
    # Prepare Controller Configuration
    # --------------------------------------

    # Ryu Controller currently expects:
    # detection_enabled
    # mitigation_enabled
    # rate_limit_pps

    controller_config = {
        "detection_enabled": detection_enabled,
        "mitigation_enabled": mitigation_enabled,
        "rate_limit_pps": (
            0 if mitigation_mode == "drop"
            else rate_limit_pps
        )
    }

    # --------------------------------------
    # Send Configuration to Ryu
    # --------------------------------------

    try:

        response = http_session.post(
            f"{CTRL}/config",
            json=controller_config,
            timeout=REQUEST_TIMEOUT
        )

        response.raise_for_status()

        # Try to read Controller response
        try:
            controller_response = response.json()

        except ValueError:
            controller_response = {
                "message": response.text
            }

        if (
            not isinstance(controller_response, dict)
            or not controller_response.get("success", False)
        ):
            return jsonify({
                "success": False,
                "message": "Ryu Controller did not apply the configuration",
                "controller_response": controller_response
            }), 502

        return jsonify({
            "success": True,
            "message": "Configuration applied successfully",
            "applied_config": {
                "detection_enabled": detection_enabled,
                "mitigation_enabled": mitigation_enabled,
                "mitigation_mode": mitigation_mode,
                "rate_limit_pps": controller_config["rate_limit_pps"]
            },
            "controller_response": controller_response
        }), 200

    except requests.Timeout:

        return jsonify({
            "success": False,
            "message": "Ryu Controller request timed out"
        }), 504

    except requests.ConnectionError:

        return jsonify({
            "success": False,
            "message": "Could not connect to Ryu Controller"
        }), 502

    except requests.HTTPError as error:

        return jsonify({
            "success": False,
            "message": "Ryu Controller rejected the configuration",
            "error": str(error),
            "controller_response": response.text
        }), 502

    except requests.RequestException as error:

        return jsonify({
            "success": False,
            "message": "Failed to send configuration",
            "error": str(error)
        }), 502


# ==========================================
# Run Flask Application
# ==========================================

if __name__ == "__main__":

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False
    )