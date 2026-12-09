package com.codeagent.core.python;

import com.codeagent.core.CodeGraphEngine;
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
 * 실제 Django·FastAPI 저장소(healthchecks, netbox, paperless-ngx, mealie, dispatch, open-webui, full-stack-fastapi-template)에서
 * 진입점이 통째로 빠지거나 경로·인증 의존성이 틀리게 나오던 모양들.
 */
class PythonRouterGapsTest {

    @TempDir
    static Path root;

    private static CodeGraphEngine.Result result;

    @BeforeAll
    static void build() throws IOException {
        // ---- Django ----
        write("proj/__init__.py", "");
        write("proj/settings.py", """
                BASE_PATH = ""
                ROOT_URLCONF = "proj.urls"
                """);
        // 하위 경로 배포용 접두사 변수, 커스텀 DRF 라우터, *router.urls 펼치기, 감싼 as_view, 다른 모듈의 패턴 목록, if 블록·append
        write("proj/urls.py", """
                from django.conf import settings
                from django.contrib.auth.decorators import login_required
                from django.urls import include, path, re_path
                from proj import views
                from proj.api import router as api_router
                from proj.plugins import plugin_patterns

                prefix = ""

                _patterns = [
                    path(f"{prefix}accounts/", include("accounts.urls")),
                    re_path(r"^api/", include([*api_router.urls, path("status/", views.status)])),
                    path("plugins/", include((plugin_patterns, "plugins"))),
                    path("app/", login_required(views.IndexView.as_view())),
                ]

                urlpatterns = [
                    path(settings.BASE_PATH, include(_patterns)),
                ]

                if settings.DEBUG:
                    urlpatterns += [path("debug/", views.debug)]

                urlpatterns.append(path("health/", views.health))
                """);
        write("proj/views.py", """
                import subprocess
                from django.views import View

                def status(request):
                    return "ok"

                def debug(request):
                    return "debug"

                def health(request):
                    return "ok"

                def plugin_list(request):
                    return "plugins"

                class IndexView(View):
                    def get(self, request):
                        return "index"
                """);
        write("proj/plugins.py", """
                from django.urls import path
                from proj import views

                plugin_patterns = [path("list/", views.plugin_list)]
                """);
        write("proj/routers.py", """
                from rest_framework.routers import DefaultRouter

                class ProjRouter(DefaultRouter):
                    pass
                """);
        write("proj/api.py", """
                from rest_framework.viewsets import ModelViewSet
                from proj.routers import ProjRouter
                from proj.models import Tag

                class ETagMixin:
                    pass

                class PassUserMixin:
                    pass

                class ObjectPermissionMixin:
                    pass

                class TagViewSet(ETagMixin, PassUserMixin, ObjectPermissionMixin, ModelViewSet[Tag]):
                    def get_queryset(self):
                        return Tag.objects.all()

                router = ProjRouter()
                router.register("tags", TagViewSet)
                """);
        write("proj/models.py", """
                class Tag:
                    pass
                """);
        write("accounts/__init__.py", "");
        write("accounts/urls.py", """
                from django.urls import path
                from accounts import views

                urlpatterns = [path("login/", views.login)]
                """);
        write("accounts/views.py", """
                def login(request):
                    return "login"
                """);

        // ---- FastAPI ----
        write("svc/__init__.py", "");
        write("svc/main.py", """
                from fastapi import FastAPI
                from svc.api import api_router
                from svc.config import settings

                app = FastAPI()
                app.include_router(api_router, prefix=settings.API_V1_STR)

                api = FastAPI()
                app.mount("/v2", api)

                from svc.reports import build_router
                app.include_router(build_router("/reports"))

                archived = build_router(prefix="/archive")
                app.include_router(archived, prefix="/old")
                """);
        write("svc/reports.py", """
                from fastapi import APIRouter

                def build_router(prefix: str) -> APIRouter:
                    router = APIRouter(prefix=prefix)

                    @router.get("/{report_id}")
                    def get_report(report_id: int):
                        return report_id

                    return router
                """);
        write("svc/config.py", """
                class Settings:
                    API_V1_STR = "/api/v1"

                settings = Settings()
                """);
        write("svc/deps.py", """
                def get_current_user():
                    return "user"

                def get_admin_user():
                    return "admin"
                """);
        // 여러 단계 include: app → api_router(prefix=/api) → admin.router(prefix=/admin) → backups.router
        write("svc/api.py", """
                from fastapi import APIRouter, Depends
                from svc import admin, items
                from svc.deps import get_current_user

                api_router = APIRouter(prefix="/api")
                api_router.include_router(admin.router, prefix="/admin")
                api_router.include_router(items.router, dependencies=[Depends(get_current_user)])
                """);
        write("svc/admin.py", """
                from fastapi import APIRouter
                from svc import backups

                router = APIRouter()
                router.include_router(backups.router)
                """);
        write("svc/routers.py", """
                from fastapi import APIRouter, Depends
                from svc.deps import get_admin_user

                class AdminAPIRouter(APIRouter):
                    def __init__(self, prefix="", **kwargs):
                        super().__init__(prefix=prefix, dependencies=[Depends(get_admin_user)], **kwargs)
                """);
        write("svc/backups.py", """
                from svc.routers import AdminAPIRouter

                base_prefix = "/backups"
                router = AdminAPIRouter(prefix=f"{base_prefix}/files")

                @router.post("/{name}/restore")
                def restore(name: str):
                    return name
                """);
        write("svc/items.py", """
                from fastapi import APIRouter

                router = APIRouter(prefix="/items")

                @router.get("/")
                def list_items():
                    return []

                @router.get("/export")
                def list_items(fmt: str = "csv"):
                    return fmt

                @router.get("/{item_id}")
                def read_item(item_id: int):
                    return item_id

                def health():
                    return "ok"

                router.add_api_route("/health", health, methods=["GET", "HEAD"])
                """);
        write("svc/v2.py", """
                from svc.main import api

                @api.get("/ping")
                def ping():
                    return "pong"
                """);
        result = CodeGraphEngine.analyze(root);
    }

    @Test
    void 경로가_변수인_path_아래의_include_를_버리지_않는다() {
        assertThat(entries()).contains(
                "ANY /accounts/login -> accounts.views.login",
                "ANY /api/status -> proj.views.status");
    }

    @Test
    void 커스텀_DRF_라우터와_펼친_router_urls_와_제네릭_ModelViewSet_의_CRUD_를_찾는다() {
        assertThat(entries()).contains(
                "GET /api/tags -> proj.api.TagViewSet.list",
                "POST /api/tags -> proj.api.TagViewSet.create",
                "GET /api/tags/{pk} -> proj.api.TagViewSet.retrieve",
                "DELETE /api/tags/{pk} -> proj.api.TagViewSet.destroy");
    }

    @Test
    void 인증과_무관한_Mixin_은_인증_단서로_달지_않는다() {
        assertThat(entry("GET /api/tags ").props().get("guards")).isEqualTo(List.of("ObjectPermissionMixin"));
    }

    @Test
    void 감싼_as_view_를_찾고_감싼_함수를_인증_단서로_단다() {
        assertThat(entry("GET /app").props().get("guards")).isEqualTo(List.of("login_required"));
    }

    @Test
    void 다른_모듈에서_가져온_패턴_목록과_if_블록의_추가와_append_를_찾는다() {
        assertThat(entries()).contains(
                "ANY /plugins/list -> proj.views.plugin_list",
                "ANY /debug -> proj.views.debug",
                "ANY /health -> proj.views.health");
    }

    @Test
    void 여러_단계_include_router_의_접두사를_모두_쌓는다() {
        assertThat(entries()).contains(
                "POST /api/v1/api/admin/backups/files/{name}/restore -> svc.backups.restore",
                "GET /api/v1/api/items/{item_id} -> svc.items.read_item");
    }

    @Test
    void 조상_include_의_dependencies_와_라우터_하위_클래스의_의존성을_단다() {
        assertThat(dependencies("GET /api/v1/api/items")).contains("svc.deps.get_current_user");
        assertThat(dependencies("POST /api/v1/api/admin/backups")).contains("svc.deps.get_admin_user");
    }

    @Test
    void mount_한_하위_앱의_라우트에_접두사를_붙인다() {
        assertThat(entries()).contains("GET /v2/ping -> svc.v2.ping");
    }

    @Test
    void 같은_이름으로_다시_정의한_핸들러의_라우트를_둘_다_찾는다() {
        assertThat(entries()).contains(
                "GET /api/v1/api/items -> svc.items.list_items@5",
                "GET /api/v1/api/items/export -> svc.items.list_items");
    }

    @Test
    void add_api_route_로_단_라우트를_찾는다() {
        assertThat(entries()).contains("GET,HEAD /api/v1/api/items/health -> svc.items.health");
    }

    @Test
    void 함수_안에서_만들어_돌려준_APIRouter_의_라우트를_찾는다() {
        assertThat(entries()).contains(
                "GET /reports/{report_id} -> svc.reports.build_router.get_report",
                "GET /old/archive/{report_id} -> svc.reports.build_router.get_report");
    }

    @SuppressWarnings("unchecked")
    private static List<String> dependencies(String prefix) {
        return (List<String>) entry(prefix).props().get("dependencies");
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
