import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('portfolio_docs', ROOT/'scripts/generate_portfolio_docs.py')
mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)

class PortfolioDocsTests(unittest.TestCase):
    def fixture(self, root):
        for name in mod.CONTEXT:
            if name=='docs/reference/CAPABILITIES.md': continue
            path=root/name; path.parent.mkdir(parents=True,exist_ok=True)
            path.write_text(f'{mod.BEGIN}\nold\n{mod.END}\n' if name=='README.md' else 'Example text\n')
        path=root/'arc_cli/registry.json'; path.parent.mkdir()
        path.write_text(json.dumps({'schema':'arc.registry/v3','commands':[{'id':'x.read','path':'x read','domain':'example','effect':'observe','maturity':'operational','argv':['PRIVATE_PROVIDER_PATH']},{'id':'x.write','path':'x write','domain':'example','effect':'mutate','maturity':'planned'}]}))

    def test_generation_and_idempotence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); self.fixture(root)
            result=mod.generated(root)
            self.assertIn('2 commands',result['README.md'])
            self.assertNotIn('PRIVATE_PROVIDER_PATH',result['llms-full.txt'])
            self.assertIn('x.write',result['docs/reference/CAPABILITIES.md'])
            for name,value in result.items():
                path=root/name; path.parent.mkdir(parents=True,exist_ok=True); path.write_text(value)
            self.assertEqual(result,mod.generated(root))

    def test_duplicate_ids_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); self.fixture(root)
            path=root/'arc_cli/registry.json'; data=json.loads(path.read_text()); data['commands'].append(data['commands'][0]); path.write_text(json.dumps(data))
            with self.assertRaises(ValueError): mod.generated(root)

if __name__=='__main__': unittest.main()
