# Batch Processing Workflows

## Working with fix_plan.json

When processing a `fix_plan.json` file (batch quality fixes):

1. Read `fix_plan.json`
2. Find the first entry with `"status": "pending"`
3. Open the file, read the full content
4. Fix each listed problem according to the quality rules in SKILL.md
5. Save the file
6. Update the entry's status to `"done"` in `fix_plan.json`
7. Repeat until all entries are done

Process **one file at a time** — batch scripting defeats the purpose of applying judgment to each entry.

## Working with migration_plan.json

When importing vulnerabilities from external sources (e.g., vulhub):

1. Read `migration_plan.json`
2. Find the first entry with `"status": "pending"`
3. Read the source material (e.g., vulhub README)
4. **Transform** the content into the tchkiller vulndb format — do not copy the README directly
5. Remove all Docker setup instructions, screenshot references, and lab-environment content
6. Research real-world payloads and verification methods if the source only has lab steps
7. Create the output file in the correct `vulndb/{category}/{product}/` path
8. Update status to `"done"` in `migration_plan.json`
9. Repeat
