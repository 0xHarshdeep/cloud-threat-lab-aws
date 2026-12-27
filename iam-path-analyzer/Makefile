.PHONY: test analyze report

test:
	python -m pytest tests -q

analyze:
	python -m iam_path_analyzer.analyze --input tests/fixtures/sandbox-iam-authz.json --format json

report:
	mkdir -p ../docs/reports
	python -m iam_path_analyzer.analyze --input tests/fixtures/sandbox-iam-authz.json --format html --out ../docs/reports/iam-privesc-report.html
	python -m iam_path_analyzer.analyze --input tests/fixtures/sandbox-iam-authz.json --format json --out ../docs/reports/iam-privesc-report.json
