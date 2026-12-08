"""Web arayüzü (isteğe bağlı).

Bu paket çekirdeği (ds, detect, engine) kullanır; çekirdek bu paketi bilmez.
Kurulum: pip install -e ".[web]"
"""

from __future__ import annotations

import os
import secrets
from collections.abc import Mapping
from typing import Any

from flask import Flask


def create_app(test_config: Mapping[str, Any] | None = None) -> Flask:
    """Uygulama fabrikası.

    Neden fabrika? Her çağrı bağımsız bir uygulama üretir. Testler temiz bir
    uygulamayla başlar, canlı sunucu ise ortam değişkenlerinden ayar okur.
    Global ``app`` nesnesi olsaydı testler birbirinin durumunu bozardı.
    """
    app = Flask(__name__)

    # Gizli anahtar oturum çerezini imzalar. Koda gömülmez; ortamdan okunur.
    # Verilmemişse süreç ömrü boyunca geçerli rastgele bir anahtar üretilir
    # (sunucu yeniden başlayınca oturumlar düşer, geliştirme için yeterli).
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("CYBER_SECRET_KEY") or secrets.token_hex(32),
    )
    if test_config is not None:
        app.config.update(test_config)

    from cyber_detector.web.routes import bp

    app.register_blueprint(bp)
    return app
