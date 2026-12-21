#!/usr/bin/env python3
"""The public inventory excludes nested optional-module source and test roots."""
from pathlib import Path
import os
import runpy
import tempfile
import unittest
from unittest.mock import patch


GENERATOR = Path(__file__).resolve().parents[1] / 'tools/render-routes.py'


class RouteInventoryTest(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, MYSCOUTEE_FRONTEND_DIR='')
        env.start()
        self.addCleanup(env.stop)
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.java = self.root / 'server/app/java/src/main/java'
        self.java.mkdir(parents=True)
        angular = self.root / 'frontend/angular/src/app/app.routes.ts'
        angular.parent.mkdir(parents=True)
        angular.write_text("export const routes = [{ path: 'entry' }];")
        routing = self.root / 'config/nginx/http/routing.conf'
        routing.parent.mkdir(parents=True)
        routing.write_text('location /api/ { proxy_pass http://api; }')
        self.render = runpy.run_path(str(GENERATOR), init_globals={'PROJECT_ROOT': self.root})['inventory']

    def source(self, path, text):
        target = self.java / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)

    def test_missing_java_checkout_cannot_produce_a_partial_public_map(self):
        self.java.rmdir()
        with self.assertRaisesRegex(ValueError, 'Missing application Java'):
            self.render()

    def test_uses_the_configured_frontend_submodule(self):
        (self.root / '.gitmodules').write_text('[submodule "frontend"]\n    path = myscoutee-frontend\n')
        (self.root / 'frontend').rename(self.root / 'myscoutee-frontend')
        self.assertIn('"/entry" 1;', self.render())

    def test_embedded_frontend_uses_packaged_routes(self):
        workspace = self.root / 'frontend/angular'
        base = workspace / 'node_modules/@fssrepository/myscoutee-base'
        base.mkdir(parents=True)
        (workspace / 'src').rename(base / 'src')
        self.assertIn('"/entry" 1;', self.render())

    def test_accepts_an_explicit_frontend_checkout(self):
        (self.root / 'frontend/angular').rename(self.root / 'web')
        with patch.dict(os.environ, MYSCOUTEE_FRONTEND_DIR=str(self.root / 'web')):
            self.assertIn('"/entry" 1;', self.render())

    def test_ignores_optional_transport_controllers_and_their_tests(self):
        self.source('com/example/PublicController.java', '''
@RestController
@RequestMapping("/public")
public class PublicController { @GetMapping("/query") void query() {} }
''')
        self.source('com/example/transport/src/main/java/InternalEndpoint.java', '''
@RestController
public class InternalEndpoint { @PostMapping(value = ExternalProtocol.PATH) void derive() {} }
''')
        self.source('com/example/transport/src/test/java/TestController.java', '''
@RestController
public class TestController { @GetMapping("/test-only") void test() {} }
''')
        rendered = self.render()
        self.assertIn('"/api/public/query" 1;', rendered)
        self.assertIn('"/entry" 1;', rendered)
        self.assertNotIn('test-only', rendered)

    def test_retains_failure_for_an_unresolved_active_public_mapping(self):
        self.source('com/example/PublicController.java', '''
@RestController
public class PublicController { @GetMapping(value = MissingProtocol.PATH) void query() {} }
''')
        with self.assertRaisesRegex(ValueError, 'Unresolved public mapping'):
            self.render()

    def test_retains_the_public_localization_dependency_endpoint(self):
        self.assertIn('"/api/i18n/bundle" 1;', self.render())


if __name__ == '__main__':
    unittest.main()
