.PHONY: test ci-yaml validate fixtures-adv git-e2e demo-assets

test:
	bash scripts/test.sh

ci-yaml:
	python3 -I scripts/build_ci_yaml.py

validate:
	bash scripts/validate.sh

fixtures-adv:
	python3 -I scripts/port_adv_fixtures.py
	python3 -I scripts/port_batch2_fixtures.py

git-e2e:
	bash scripts/git_e2e.sh

demo-assets:
	python3 -I scripts/render_demo.py
