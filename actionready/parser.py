import re
import yaml

MAX_BYTES = 1024 * 1024

class WorkflowLoader(yaml.SafeLoader):
    """Use YAML 1.2 boolean behavior for keys such as 'on'."""
WorkflowLoader.yaml_implicit_resolvers = {
    k: [(tag, rx) for tag, rx in v if tag != 'tag:yaml.org,2002:bool']
    for k, v in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
WorkflowLoader.add_implicit_resolver('tag:yaml.org,2002:bool', re.compile(r'^(?:true|false|True|False|TRUE|FALSE)$'), list('tTfF'))

def mapping(loader, node, deep=False):
    result = {}
    for k, v in node.value:
        key = loader.construct_object(k, deep=deep)
        if not isinstance(key, (str, int, float, bool, type(None))):
            raise yaml.YAMLError('unsupported mapping key')
        if key in result:
            raise yaml.YAMLError('duplicate mapping key')
        result[key] = loader.construct_object(v, deep=deep)
    return result
WorkflowLoader.add_constructor('tag:yaml.org,2002:map', mapping)

def read_yaml(path):
    with path.open('rb') as handle:
        data = handle.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError('workflow exceeds 1 MiB')
    # Reject aliases to bound expansion; report incomplete rather than silently skip.
    depth = 0
    for event in yaml.parse(data, Loader=WorkflowLoader):
        if isinstance(event, yaml.ScalarEvent):
            # Surrogate code points are not valid Unicode scalar values.
            event.value.encode('utf-8')
        if isinstance(event, yaml.AliasEvent):
            raise ValueError('YAML aliases are not supported by this scanner')
        if isinstance(event, (yaml.MappingStartEvent, yaml.SequenceStartEvent)):
            depth += 1
            if depth > 64:
                raise ValueError('YAML nesting exceeds 64 levels')
        elif isinstance(event, (yaml.MappingEndEvent, yaml.SequenceEndEvent)):
            depth -= 1
    return yaml.load(data, Loader=WorkflowLoader)

