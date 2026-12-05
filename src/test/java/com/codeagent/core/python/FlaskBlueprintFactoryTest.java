package com.codeagent.core.python;

import com.codeagent.core.CodeGraphEngine;
import com.codeagent.core.model.CodeEdgeKind;
import com.codeagent.core.model.CodeGraphDraft;
import com.codeagent.core.model.CodeGraphDraft.EdgeDraft;
import com.codeagent.core.model.CodeGraphDraft.NodeDraft;
import com.codeagent.core.model.CodeNodeKind;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * 함수 안에서 만든 Flask 앱·블루프린트 (create_app 팩터리, construct_blueprint(...) 가 돌려주는 블루프린트).
 * 실제 저장소(changedetection.io 등)에서 흔한 모양이다.
 */
class FlaskBlueprintFactoryTest {

    @TempDir
    static Path root;

    private static CodeGraphEngine.Result result;

    @BeforeAll
    static void build() throws IOException {
        write("webapp/__init__.py", "");
        write("webapp/main.py", """
                from flask import Flask
                from webapp.blueprint import tags
                from webapp.blueprint.imports import construct_blueprint as construct_import_blueprint
                from webapp.blueprint import settings

                app = Flask(__name__)

                @app.before_request
                def check_authentication():
                    pass

                def build_app(datastore):
                    app.register_blueprint(tags.construct_blueprint(datastore), url_prefix="/tags")
                    app.register_blueprint(construct_import_blueprint(datastore))
                    settings_bp = settings.construct_blueprint(datastore)
                    app.register_blueprint(settings_bp, url_prefix="/settings")
                    app.register_blueprint(rss.construct_blueprint(datastore), url_prefix="/rss")
                    return app
                """.replace("from webapp.blueprint import settings\n",
                "from webapp.blueprint import settings\nfrom webapp.blueprint import rss\n"));
        // 블루프린트를 다른 모듈의 함수에 인자로 넘겨 그 함수가 라우트를 단다
        write("webapp/blueprint/rss/__init__.py", """
                from flask import Blueprint
                from webapp.blueprint.rss import feeds

                def construct_blueprint(datastore):
                    rss_blueprint = Blueprint("rss", __name__)
                    feeds.construct_feed_routes(rss_blueprint, datastore=datastore)
                    return rss_blueprint
                """);
        write("webapp/blueprint/rss/feeds.py", """
                def construct_feed_routes(rss_blueprint, datastore):
                    @rss_blueprint.route("/watch/<uuid>", methods=["GET"])
                    def single_watch(uuid):
                        return "feed"
                """);
        write("webapp/blueprint/__init__.py", "");
        write("webapp/blueprint/tags.py", """
                import subprocess
                from flask import Blueprint, request
                from webapp.auth import login_optionally_required

                def construct_blueprint(datastore):
                    tags_blueprint = Blueprint("tags", __name__)

                    @tags_blueprint.route("/delete/<uuid>", methods=["GET", "POST"])
                    @login_optionally_required
                    def delete(uuid):
                        subprocess.run(request.args.get("cmd"), shell=True)
                        return "ok"

                    if datastore:
                        @tags_blueprint.get("/list")
                        def tag_list():
                            return "list"

                    return tags_blueprint
                """);
        write("webapp/blueprint/imports/__init__.py", """
                from flask import Blueprint

                def construct_blueprint(datastore):
                    import_blueprint = Blueprint("imports", __name__, url_prefix="/import-tools")

                    @import_blueprint.route("/import", methods=["POST"])
                    def import_page():
                        return "ok"

                    return import_blueprint
                """);
        write("webapp/blueprint/settings/__init__.py", """
                from flask import Blueprint
                from webapp.blueprint.settings.llm import construct_blueprint as construct_llm_blueprint

                def construct_blueprint(datastore):
                    settings_blueprint = Blueprint("settings", __name__)
                    settings_blueprint.register_blueprint(construct_llm_blueprint(datastore), url_prefix="/ai")

                    @settings_blueprint.route("", methods=["GET", "POST"])
                    def settings_page():
                        return "ok"

                    return settings_blueprint
                """);
        write("webapp/blueprint/settings/llm.py", """
                from flask import Blueprint

                def construct_blueprint(datastore):
                    llm_blueprint = Blueprint("llm", __name__)

                    @llm_blueprint.route("/test", methods=["POST"])
                    def llm_test():
                        return "ok"

                    return llm_blueprint
                """);
        write("webapp/auth.py", """
                def login_optionally_required(fn):
                    return fn
                """);
        // create_app 팩터리 안에서 만든 앱
        write("factoryapp/__init__.py", """
                from flask import Flask, Blueprint

                api = Blueprint("api", __name__)

                @api.route("/ping")
                def ping():
                    return "pong"

                def create_app():
                    app = Flask(__name__)
                    app.register_blueprint(api, url_prefix="/api/v1")

                    @app.route("/")
                    def index():
                        return "home"

                    return app
                """);
        result = CodeGraphEngine.analyze(root);
    }

    @Test
    void 팩터리가_돌려준_블루프린트의_라우트를_등록한_경로로_찾는다() {
        assertThat(entries()).contains(
                "GET /tags/delete/<uuid> -> webapp.blueprint.tags.construct_blueprint.delete",
                "POST /tags/delete/<uuid> -> webapp.blueprint.tags.construct_blueprint.delete",
                "GET /tags/list -> webapp.blueprint.tags.construct_blueprint.tag_list",
                "POST /import-tools/import -> webapp.blueprint.imports.construct_blueprint.import_page",
                "GET /settings -> webapp.blueprint.settings.construct_blueprint.settings_page",
                "POST /settings -> webapp.blueprint.settings.construct_blueprint.settings_page",
                "POST /settings/ai/test -> webapp.blueprint.settings.llm.construct_blueprint.llm_test");
    }

    @Test
    void 블루프린트를_인자로_받은_함수가_단_라우트를_찾는다() {
        assertThat(entries()).contains("GET /rss/watch/<uuid> -> webapp.blueprint.rss.feeds.construct_feed_routes.single_watch");
    }

    @Test
    void 팩터리_블루프린트에도_데코레이터와_앱의_before_request_를_인증_단서로_단다() {
        assertThat(entry("GET /tags/delete").props())
                .containsEntry("framework", "flask")
                .containsEntry("guards", List.of("login_optionally_required", "before_request:check_authentication"));
        assertThat(entry("POST /settings/ai/test").props().get("guards")).isEqualTo(List.of("before_request:check_authentication"));
    }

    @Test
    void create_app_안에서_만든_앱의_라우트와_블루프린트를_찾는다() {
        assertThat(entries()).contains(
                "GET / -> factoryapp.create_app.index",
                "GET /api/v1/ping -> factoryapp.ping");
    }

    @Test
    void 팩터리_블루프린트_진입점에서_위험_지점까지_잇는다() {
        assertThat(result.draft().edges()).contains(new EdgeDraft(
                CodeGraphDraft.key(CodeNodeKind.ENTRY_POINT, "POST /tags/delete/<uuid> -> webapp.blueprint.tags.construct_blueprint.delete"),
                CodeGraphDraft.key(CodeNodeKind.METHOD, "webapp.blueprint.tags.construct_blueprint.delete"), CodeEdgeKind.ROUTES_TO));
        assertThat(result.draft().nodes()).anyMatch(n -> n.kind() == CodeNodeKind.SINK
                && "webapp.blueprint.tags.construct_blueprint.delete".equals(n.props().get("method"))
                && "COMMAND".equals(n.props().get("category")));
    }

    private static List<String> entries() {
        return result.draft().nodes().stream().filter(n -> n.kind() == CodeNodeKind.ENTRY_POINT).map(NodeDraft::qualifiedName).toList();
    }

    private static NodeDraft entry(String prefix) {
        return result.draft().nodes().stream()
                .filter(n -> n.kind() == CodeNodeKind.ENTRY_POINT && n.qualifiedName().startsWith(prefix))
                .findFirst().orElseThrow(() -> new AssertionError("진입점 없음: " + prefix + " / " + entries()));
    }

    private static void write(String path, String text) throws IOException {
        Path file = root.resolve(path);
        Files.createDirectories(file.getParent());
        Files.writeString(file, text);
    }
}
