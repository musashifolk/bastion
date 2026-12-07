.PHONY: check dry-run up-pki down-pki report install lint

install:
	pip install -r compliance-checker/requirements.txt

check:
	cd compliance-checker && python checker.py

dry-run:
	cd compliance-checker && python checker.py --dry-run

lint:
	cd compliance-checker && ruff check .

up-pki:
	cd pki/step-ca && docker compose up -d

down-pki:
	cd pki/step-ca && docker compose down

report:
	@open compliance-checker/reports/report.html 2>/dev/null || \
	xdg-open compliance-checker/reports/report.html 2>/dev/null || \
	echo "Open compliance-checker/reports/report.html in your browser"