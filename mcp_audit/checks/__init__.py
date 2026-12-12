from . import broad_capabilities, hidden_instructions, weak_schemas

# Add new checks here; each module exposes run(tools) -> list[Finding]
ALL_CHECKS = [hidden_instructions.run, broad_capabilities.run, weak_schemas.run]
