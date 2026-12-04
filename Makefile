.PHONY: install test lint clean fetch digest

install:
	pip install -e ".[dev]"

test:
	pytest -v

lint:
	flake8 src/ tests/
	mypy src/

fetch:
	ti-aggregator --mock fetch
	ti-aggregator --mock rss-fetch

digest:
	ti-aggregator --mock digest --fetch -o ./output

clean:
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete
	rm -rf .pytest_cache .mypy_cache dist build *.egg-info output/

docs:
	mkdocs serve

docs-deploy:
	mkdocs gh-deploy --force
