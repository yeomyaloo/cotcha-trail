package com.codeagent.core.python;

import com.codeagent.core.model.CodeEdgeKind;
import com.codeagent.core.model.CodeGraphDraft;
import com.codeagent.core.model.CodeGraphDraft.NodeDraft;
import com.codeagent.core.model.CodeNodeKind;
import com.codeagent.core.python.PythonModule.ClassInfo;
import com.codeagent.core.python.PythonModule.FunctionInfo;
import com.codeagent.core.rules.PythonSinkRules;
import com.codeagent.core.rules.SinkRule;
import org.treesitter.TSNode;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static com.codeagent.core.python.PythonModule.firstNamedChild;
import static com.codeagent.core.python.PythonModule.isNull;
import static com.codeagent.core.python.PythonModule.namedChildren;

/**
 * 파싱한 Python 모듈들로 코드 그래프를 만든다.
 * <ul>
 *   <li>구조: FILE → CLASS → METHOD, FILE → METHOD(최상위 함수)</li>
 *   <li>진입점: FastAPI 라우터 데코레이터(@app.get, @router.post …) → ROUTES_TO, Depends(...) 의존 함수는 CALLS.
 *       Flask·Django 는 {@link PythonWebFrameworks}</li>
 *   <li>호출: import 표로 이름을 정규화해 프로젝트 함수면 CALLS, 위험 API 면 SINK</li>
 * </ul>
 * 타입 추론은 하지 않고 "변수 = 생성자/함수 호출" 대입과 with ... as 만 따라간다.
 */
final class PythonGraphBuilder {

    private static final int SNIPPET_MAX_LENGTH = 300;

    private static final Set<String> FASTAPI_APP_TYPES = Set.of(
            "fastapi.FastAPI", "fastapi.APIRouter", "fastapi.routing.APIRouter", "fastapi.applications.FastAPI",
            "starlette.applications.Starlette", "starlette.routing.Router");
    private static final Map<String, String> ROUTE_VERBS = Map.of(
            "get", "GET", "post", "POST", "put", "PUT", "delete", "DELETE", "patch", "PATCH",
            "options", "OPTIONS", "head", "HEAD", "api_route", "", "websocket", "WEBSOCKET", "route", "");
    private static final Set<String> DEPENDS = Set.of(
            "fastapi.Depends", "fastapi.Security", "fastapi.params.Depends", "fastapi.params.Security");

    /** import 하지 않아도 쓸 수 있는 이름. 위험 규칙(eval, open 등)과 맞추려고 builtins. 를 붙인다 */
    private static final Set<String> BUILTINS = Set.of(
            "open", "eval", "exec", "compile", "__import__", "print", "len", "range", "str", "int", "float", "bool",
            "list", "dict", "set", "tuple", "isinstance", "issubclass", "getattr", "setattr", "hasattr", "super",
            "enumerate", "zip", "map", "filter", "sorted", "min", "max", "sum", "any", "all", "abs", "round",
            "repr", "type", "id", "iter", "next", "vars", "dir", "format", "hash", "hex", "ord", "chr", "input",
            "bytes", "bytearray", "frozenset", "object", "property", "staticmethod", "classmethod", "reversed",
            "divmod", "pow", "callable", "delattr", "globals", "locals", "memoryview", "slice", "ascii", "bin", "oct",
            "breakpoint", "aiter", "anext", "exit", "quit", "NotImplementedError", "ValueError", "TypeError",
            "KeyError", "RuntimeError", "Exception", "IndexError", "AttributeError", "OSError", "IOError",
            "PermissionError", "FileNotFoundError", "StopIteration", "AssertionError", "ImportError", "TimeoutError",
            "ConnectionError", "UnicodeDecodeError", "LookupError", "ArithmeticError", "ZeroDivisionError");

    private final java.nio.file.Path root;
    private final List<PythonModule> modules;
    private final CodeGraphDraft draft;

    /** 모듈 이름의 모든 접미사 → 모듈 (backend.app.main 은 app.main, main 으로도 찾음). 겹치면 null */
    private final Map<String, PythonModule> moduleBySuffix = new HashMap<>();
    private final Map<String, FunctionInfo> functions = new LinkedHashMap<>();
    private final Map<String, ClassInfo> classes = new LinkedHashMap<>();
    /** FastAPI 앱·라우터 변수(모듈.변수) → 라우터 (자기 prefix·dependencies 와 어디에 붙었는지) */
    private final Map<String, Router> routers = new LinkedHashMap<>();
    /** 함수 안에서 APIRouter(prefix=인자) 로 만든 라우터 키 → {함수 이름, 인자 이름}. 부른 쪽이 넘긴 값을 접두사로 쓴다 */
    private final Map<String, String[]> prefixParameters = new HashMap<>();
    private final Set<String> createdBodies = new HashSet<>();

    /**
     * @param dependencies 라우터를 만들 때 준 dependencies (APIRouter 하위 클래스가 super().__init__ 에 넘긴 것 포함)
     * @param includes     이 라우터를 붙인 include_router·mount 들
     */
    private record Router(String key, String ownPrefix, List<Include> includes, List<String> dependencies) {
    }

    /** parent.include_router(child, prefix=, dependencies=) 또는 parent.mount(prefix, child). parent 를 모르면 null */
    private record Include(String parent, String prefix, List<String> dependencies) {
    }

    /** 라우터가 실제로 열리는 경로 접두사(자기 prefix 포함)와 거기까지 쌓인 의존 함수 */
    private record Mounted(String prefix, List<String> dependencies) {
    }

    /** @param root 저장소 폴더 (.env 처럼 Python 이 아닌 설정 파일을 읽을 때) */
    PythonGraphBuilder(java.nio.file.Path root, List<PythonModule> modules, CodeGraphDraft draft) {
        this.root = root;
        this.modules = modules;
        this.draft = draft;
        Set<String> ambiguous = new HashSet<>();
        for (PythonModule module : modules) {
            String[] parts = module.name.split("\\.");
            for (int i = 0; i < parts.length; i++) {
                String suffix = String.join(".", java.util.Arrays.copyOfRange(parts, i, parts.length));
                if (moduleBySuffix.containsKey(suffix) && moduleBySuffix.get(suffix) != module) {
                    ambiguous.add(suffix);
                }
                moduleBySuffix.putIfAbsent(suffix, module);
            }
            functions.putAll(module.functions);
            classes.putAll(module.classes);
        }
        // 이름 전체가 같은 모듈은 그대로 두고, 접미사만 겹치는 것은 지운다
        for (String suffix : ambiguous) {
            PythonModule exact = modules.stream().filter(m -> m.name.equals(suffix)).findFirst().orElse(null);
            if (exact != null) {
                moduleBySuffix.put(suffix, exact);
            } else {
                moduleBySuffix.remove(suffix);
            }
        }
    }

    void build() {
        modules.forEach(this::addStructure);
        classes.values().forEach(this::addOverrides);
        List.copyOf(functions.values()).forEach(this::collectFunctionRouters);
        modules.forEach(this::collectRouters);
        modules.forEach(this::collectIncludes);
        for (FunctionInfo fn : functions.values()) {
            addEntryPoints(fn);
        }
        for (PythonModule module : modules) {
            addApiRoutes(module.body);
        }
        for (FunctionInfo fn : functions.values()) {
            addApiRoutes(fn);
        }
        new PythonWebFrameworks(this, root, modules, draft).addEntryPoints();
        for (PythonModule module : modules) {
            addCalls(module.body);
        }
        for (FunctionInfo fn : functions.values()) {
            addCalls(fn);
        }
    }

    // ---- 구조 ----

    private void addStructure(PythonModule module) {
        String fileKey = draft.addNode(new NodeDraft(CodeNodeKind.FILE, module.filePath, module.filePath, null, null,
                Map.of("language", "python", "module", module.name)));
        for (ClassInfo cls : module.classes.values()) {
            Map<String, Object> props = new LinkedHashMap<>();
            props.put("declaration", "class");
            props.put("annotations", cls.decorators());
            props.put("superTypes", cls.bases().stream().map(b -> {
                String q = qualify(b, module.body, Map.of());
                return q == null ? b : q;
            }).toList());
            props.put("language", "python");
            String classKey = draft.addNode(node(CodeNodeKind.CLASS, cls.qualifiedName(), module, cls.outer(), props));
            String parent = parentClassKey(cls.qualifiedName());
            draft.addEdge(parent != null ? parent : fileKey, classKey, CodeEdgeKind.CONTAINS);
        }
        for (FunctionInfo fn : module.functions.values()) {
            Map<String, Object> props = new LinkedHashMap<>();
            props.put("name", fn.name());
            props.put("annotations", fn.decorators());
            props.put("language", "python");
            String methodKey = draft.addNode(node(CodeNodeKind.METHOD, fn.qualifiedName(), module, fn.outer(), props));
            String owner = fn.owner() != null ? CodeGraphDraft.key(CodeNodeKind.CLASS, fn.owner().qualifiedName()) : null;
            draft.addEdge(owner != null ? owner : fileKey, methodKey, CodeEdgeKind.CONTAINS);
        }
    }

    private String parentClassKey(String qualifiedName) {
        int dot = qualifiedName.lastIndexOf('.');
        String parent = dot < 0 ? null : qualifiedName.substring(0, dot);
        return parent != null && classes.containsKey(parent) ? CodeGraphDraft.key(CodeNodeKind.CLASS, parent) : null;
    }

    /** 부모 클래스의 같은 이름 메서드 → 자식 메서드 */
    private void addOverrides(ClassInfo cls) {
        for (ClassInfo ancestor : ancestors(cls)) {
            for (FunctionInfo method : cls.methods().values()) {
                FunctionInfo base = ancestor.methods().get(method.name());
                if (base != null) {
                    draft.addEdge(methodKey(base), methodKey(method), CodeEdgeKind.OVERRIDDEN_BY);
                }
            }
        }
    }

    List<ClassInfo> ancestors(ClassInfo cls) {
        List<ClassInfo> result = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        List<ClassInfo> queue = new ArrayList<>(List.of(cls));
        while (!queue.isEmpty()) {
            ClassInfo current = queue.remove(0);
            for (String base : current.bases()) {
                ClassInfo resolved = projectClass(qualify(base, current.module().body, Map.of()));
                if (resolved != null && seen.add(resolved.qualifiedName())) {
                    result.add(resolved);
                    queue.add(resolved);
                }
            }
        }
        return result;
    }

    // ---- FastAPI 진입점 ----

    /** 모듈 최상위의 app = FastAPI(...), router = APIRouter(prefix=...) */
    private void collectRouters(PythonModule module) {
        module.moduleAssignments.forEach((variable, value) -> {
            if (!value.getType().equals("call")) {
                return;
            }
            String callee = qualify(module.text(value.getChildByFieldName("function")), module.body, Map.of());
            if (callee == null) {
                return;
            }
            ClassInfo subclass = FASTAPI_APP_TYPES.contains(callee) ? null : fastApiSubclass(callee);
            if (FASTAPI_APP_TYPES.contains(callee) || subclass != null) {
                TSNode args = value.getChildByFieldName("arguments");
                String prefix = resolvedString(module, keywordArgument(module, args, "prefix"));
                List<String> dependencies = dependencyNames(module, keywordArgument(module, args, "dependencies"));
                if (subclass != null) {
                    dependencies.addAll(constructorDependencies(subclass));
                }
                routers.put(module.name + "." + variable, new Router(module.name + "." + variable,
                        prefix == null ? "" : prefix, new ArrayList<>(), dependencies));
                return;
            }
            // reports = build_router("/reports"): 함수가 만들어 돌려준 라우터를 이 변수 이름으로도 붙일 수 있게 한다
            Router returned = returnedRouter(module, value);
            if (returned != null) {
                String key = module.name + "." + variable;
                routers.put(key, new Router(key, "", new ArrayList<>(), new ArrayList<>()));
                returned.includes().add(new Include(key, boundPrefix(module, value, returned), List.of()));
            }
        });
    }

    /** def build_router(prefix): router = APIRouter(prefix=prefix) ... 처럼 함수 안에서 만든 앱·라우터 */
    private void collectFunctionRouters(FunctionInfo fn) {
        if (fn.node() == null) {
            return;
        }
        PythonModule module = fn.module();
        for (TSNode assignment : descendants(fn.node().getChildByFieldName("body"), "assignment")) {
            TSNode left = assignment.getChildByFieldName("left");
            TSNode right = assignment.getChildByFieldName("right");
            if (isNull(left) || !left.getType().equals("identifier") || isNull(right) || !right.getType().equals("call")) {
                continue;
            }
            String callee = qualify(module.text(right.getChildByFieldName("function")), fn, Map.of());
            ClassInfo subclass = callee == null || FASTAPI_APP_TYPES.contains(callee) ? null : fastApiSubclass(callee);
            if (callee == null || !FASTAPI_APP_TYPES.contains(callee) && subclass == null) {
                continue;
            }
            String key = fn.qualifiedName() + "." + module.text(left);
            TSNode args = right.getChildByFieldName("arguments");
            TSNode prefixNode = keywordArgument(module, args, "prefix");
            String prefix = resolvedString(module, prefixNode);
            if (prefix == null && prefixNode != null && prefixNode.getType().equals("identifier")
                    && parameterNames(fn).contains(module.text(prefixNode))) {
                prefixParameters.put(key, new String[]{fn.qualifiedName(), module.text(prefixNode)});
            }
            List<String> dependencies = dependencyNames(module, keywordArgument(module, args, "dependencies"));
            if (subclass != null) {
                dependencies.addAll(constructorDependencies(subclass));
            }
            routers.put(key, new Router(key, prefix == null ? "" : prefix, new ArrayList<>(), dependencies));
        }
    }

    /** build_router(...) 호출이 돌려주는 라우터 (함수 안에서 만들어 return 한 지역 변수). 모르면 null */
    private Router returnedRouter(PythonModule module, TSNode call) {
        FunctionInfo fn = projectFunction(qualify(module.text(call.getChildByFieldName("function")), module.body, Map.of()));
        if (fn == null || fn.node() == null) {
            return null;
        }
        for (TSNode ret : descendants(fn.node().getChildByFieldName("body"), "return_statement")) {
            TSNode value = firstNamedChild(ret);
            if (!isNull(value) && value.getType().equals("identifier")) {
                Router router = routers.get(fn.qualifiedName() + "." + fn.module().text(value));
                if (router != null) {
                    return router;
                }
            }
        }
        return null;
    }

    /** 라우터의 prefix 가 함수 인자라면 이 호출이 그 인자로 넘긴 문자열. 없으면 "" */
    private String boundPrefix(PythonModule module, TSNode call, Router router) {
        String[] parameter = prefixParameters.get(router.key());
        FunctionInfo fn = parameter == null ? null : functions.get(parameter[0]);
        if (fn == null) {
            return "";
        }
        TSNode args = call.getChildByFieldName("arguments");
        TSNode argument = keywordArgument(module, args, parameter[1]);
        if (argument == null) {
            int index = parameterNames(fn).indexOf(parameter[1]);
            List<TSNode> positional = positionalArguments(args);
            argument = index >= 0 && index < positional.size() ? positional.get(index) : null;
        }
        String value = argument == null ? null : resolvedString(module, argument);
        return value == null ? "" : value;
    }

    /** 함수의 인자 이름 (self 포함, *args·**kwargs 제외) */
    private static List<String> parameterNames(FunctionInfo fn) {
        List<String> names = new ArrayList<>();
        if (fn.node() == null) {
            return names;
        }
        for (TSNode parameter : namedChildren(fn.node().getChildByFieldName("parameters"))) {
            TSNode name = switch (parameter.getType()) {
                case "identifier" -> parameter;
                case "typed_parameter" -> firstNamedChild(parameter);
                case "default_parameter", "typed_default_parameter" -> parameter.getChildByFieldName("name");
                default -> null;
            };
            if (!isNull(name) && name.getType().equals("identifier")) {
                names.add(fn.module().text(name));
            }
        }
        return names;
    }

    /**
     * 라우터 변수 이름을 이 위치에서 푼다. 함수 안이면 지역(바깥 함수 포함)에서 만든 라우터를 먼저 본다.
     * 데코레이터는 함수를 정의하는 쪽 범위에서 계산되므로 context 는 데코레이터가 붙은 함수의 바깥이다
     */
    private Router scopedRouter(FunctionInfo context, String objectText) {
        if (objectText.matches("\\w+")) {
            String scope = context.isModuleBody() ? null : context.qualifiedName();
            while (scope != null && functions.containsKey(scope)) {
                Router local = routers.get(scope + "." + objectText);
                if (local != null) {
                    return local;
                }
                int dot = scope.lastIndexOf('.');
                scope = dot < 0 ? null : scope.substring(0, dot);
            }
        }
        return router(qualify(objectText, context.module().body, Map.of()));
    }

    /** 함수가 정의된 바깥 범위: 바깥 함수가 있으면 그 함수, 아니면 모듈 */
    private FunctionInfo enclosing(FunctionInfo fn) {
        int dot = fn.qualifiedName().lastIndexOf('.');
        FunctionInfo outer = dot < 0 ? null : functions.get(fn.qualifiedName().substring(0, dot));
        return outer != null ? outer : fn.module().body;
    }

    /** 이 노드 아래에서 주어진 종류의 노드. 중첩 함수·클래스 정의 안은 들어가지 않는다 */
    private static List<TSNode> descendants(TSNode node, String type) {
        List<TSNode> result = new ArrayList<>();
        if (isNull(node)) {
            return result;
        }
        for (TSNode child : namedChildren(node)) {
            String childType = child.getType();
            if (childType.equals("function_definition") || childType.equals("class_definition")
                    || childType.equals("decorated_definition") || childType.equals("lambda")) {
                continue;
            }
            if (childType.equals(type)) {
                result.add(child);
            }
            result.addAll(descendants(child, type));
        }
        return result;
    }

    private final Map<String, Boolean> routerSubclasses = new HashMap<>();

    /**
     * 앱·라우터 타입(FastAPI, APIRouter, DRF 라우터, Flask·Blueprint)을 상속한 프로젝트 클래스인지.
     * class NetBoxRouter(DefaultRouter), class UserAPIRouter(APIRouter) 로 만든 변수도 라우터로 본다
     */
    boolean isRouterSubclass(String qualified) {
        if (qualified == null) {
            return false;
        }
        Boolean known = routerSubclasses.get(qualified);
        if (known != null) {
            return known;
        }
        routerSubclasses.put(qualified, false);
        ClassInfo cls = projectClass(qualified);
        boolean result = false;
        if (cls != null) {
            List<ClassInfo> lineage = new ArrayList<>(List.of(cls));
            lineage.addAll(ancestors(cls));
            outer:
            for (ClassInfo c : lineage) {
                for (String base : c.bases()) {
                    String resolved = qualify(base, c.module().body, Map.of());
                    if (resolved != null && (FASTAPI_APP_TYPES.contains(resolved) || PythonWebFrameworks.ROUTER_OBJECT_TYPES.contains(resolved))) {
                        result = true;
                        break outer;
                    }
                }
            }
        }
        routerSubclasses.put(qualified, result);
        return result;
    }

    /** class UserAPIRouter(APIRouter) 처럼 FastAPI 앱·라우터를 상속한 프로젝트 클래스. 아니면 null */
    private ClassInfo fastApiSubclass(String qualified) {
        ClassInfo cls = projectClass(qualified);
        if (cls == null) {
            return null;
        }
        List<ClassInfo> lineage = new ArrayList<>(List.of(cls));
        lineage.addAll(ancestors(cls));
        for (ClassInfo c : lineage) {
            for (String base : c.bases()) {
                if (FASTAPI_APP_TYPES.contains(qualify(base, c.module().body, Map.of()))) {
                    return cls;
                }
            }
        }
        return null;
    }

    /** 라우터 하위 클래스(와 그 상위)의 __init__ 이 super().__init__(dependencies=[Depends(...)]) 로 거는 의존 함수 */
    private List<String> constructorDependencies(ClassInfo cls) {
        List<String> result = new ArrayList<>();
        List<ClassInfo> lineage = new ArrayList<>(List.of(cls));
        lineage.addAll(ancestors(cls));
        for (ClassInfo c : lineage) {
            FunctionInfo init = c.methods().get("__init__");
            if (init == null) {
                continue;
            }
            for (TSNode call : calls(init.node(), true)) {
                String function = c.module().text(call.getChildByFieldName("function"));
                if (function.startsWith("super(") && function.endsWith(".__init__")) {
                    result.addAll(dependencyNames(c.module(), keywordArgument(c.module(), call.getChildByFieldName("arguments"), "dependencies")));
                }
            }
        }
        return result;
    }

    /** app.include_router(users.router, prefix="/api", dependencies=[...]) 와 app.mount("/api/v1", app=sub_app) 로 붙은 경로 */
    private void collectIncludes(PythonModule module) {
        for (TSNode call : calls(module.root, false)) {
            TSNode function = call.getChildByFieldName("function");
            if (!function.getType().equals("attribute")) {
                continue;
            }
            String attribute = module.text(function.getChildByFieldName("attribute"));
            if (!attribute.equals("include_router") && !attribute.equals("mount")) {
                continue;
            }
            Router parent = router(qualify(module.text(function.getChildByFieldName("object")), module.body, Map.of()));
            TSNode args = call.getChildByFieldName("arguments");
            List<TSNode> positional = positionalArguments(args);
            TSNode childNode;
            String prefix;
            List<String> dependencies;
            if (attribute.equals("include_router")) {
                childNode = positional.isEmpty() ? keywordArgument(module, args, "router") : positional.get(0);
                prefix = resolvedString(module, keywordArgument(module, args, "prefix"));
                dependencies = dependencyNames(module, keywordArgument(module, args, "dependencies"));
            } else {
                // mount 는 정적 파일(StaticFiles) 등 라우터가 아닌 것도 붙이므로, 아는 라우터일 때만 본다
                childNode = positional.size() >= 2 ? positional.get(1) : keywordArgument(module, args, "app");
                prefix = resolvedString(module, positional.isEmpty() ? keywordArgument(module, args, "path") : positional.get(0));
                dependencies = new ArrayList<>();
            }
            Router child = childNode == null ? null : router(qualify(module.text(childNode), module.body, Map.of()));
            String bound = "";
            // app.include_router(build_router("/reports")): 함수가 만들어 돌려준 라우터
            if (child == null && childNode != null && childNode.getType().equals("call")) {
                child = returnedRouter(module, childNode);
                bound = child == null ? "" : boundPrefix(module, childNode, child);
            }
            if (child == null || child == parent) {
                continue;
            }
            String includePrefix = prefix == null ? "" : prefix;
            if (!bound.isEmpty()) {
                includePrefix = joinPath(includePrefix, bound);
            }
            child.includes().add(new Include(parent == null ? null : parent.key(), includePrefix, dependencies));
        }
    }

    /**
     * 라우터가 열리는 접두사들. include_router·mount 를 거슬러 올라가며 조상 라우터의 prefix 와 dependencies 를 모두 쌓는다
     * (app → api_router(prefix="/api/v1") → users.router 면 users 의 라우트는 /api/v1 아래, 조상의 Depends 도 받음).
     * 어디에도 붙지 않았으면 자기 prefix 만.
     */
    private List<Mounted> mounted(Router router, Set<String> visiting) {
        if (router.includes().isEmpty() || !visiting.add(router.key())) {
            return List.of(new Mounted(router.ownPrefix(), router.dependencies()));
        }
        Map<String, Mounted> result = new LinkedHashMap<>();
        for (Include include : router.includes()) {
            Router parent = include.parent() == null ? null : routers.get(include.parent());
            List<Mounted> above = parent == null ? List.of(new Mounted("", List.of())) : mounted(parent, visiting);
            for (Mounted m : above) {
                List<String> dependencies = new ArrayList<>(m.dependencies());
                dependencies.addAll(include.dependencies());
                dependencies.addAll(router.dependencies());
                String prefix = joinPath(joinPath(m.prefix(), include.prefix()), router.ownPrefix());
                result.merge(prefix, new Mounted(prefix, dependencies), (a, b) -> {
                    List<String> merged = new ArrayList<>(a.dependencies());
                    b.dependencies().stream().filter(d -> !merged.contains(d)).forEach(merged::add);
                    return new Mounted(prefix, merged);
                });
            }
        }
        visiting.remove(router.key());
        return List.copyOf(result.values());
    }

    /** 정규화 이름 → 라우터. 모듈 이름은 접미사로 맞춘다 (app.api.scan.router ↔ backend.app.api.scan.router) */
    private Router router(String qualified) {
        if (qualified == null) {
            return null;
        }
        Router exact = routers.get(qualified);
        int dot = qualified.lastIndexOf('.');
        if (exact != null || dot < 0) {
            return exact;
        }
        PythonModule module = moduleBySuffix.get(qualified.substring(0, dot));
        return module == null ? null : routers.get(module.name + qualified.substring(dot));
    }

    private void addEntryPoints(FunctionInfo fn) {
        if (fn.outer() == null || !fn.outer().getType().equals("decorated_definition")) {
            return;
        }
        PythonModule module = fn.module();
        for (TSNode decorator : namedChildren(fn.outer())) {
            if (!decorator.getType().equals("decorator")) {
                continue;
            }
            TSNode call = firstNamedChild(decorator);
            if (isNull(call) || !call.getType().equals("call")) {
                continue;
            }
            TSNode function = call.getChildByFieldName("function");
            if (!function.getType().equals("attribute")) {
                continue;
            }
            String verb = module.text(function.getChildByFieldName("attribute"));
            String httpMethod = ROUTE_VERBS.get(verb);
            Router router = httpMethod == null ? null : scopedRouter(enclosing(fn), module.text(function.getChildByFieldName("object")));
            if (httpMethod == null || router == null) {
                continue;
            }
            TSNode args = call.getChildByFieldName("arguments");
            String path = stringValue(module, firstPositional(args));
            if (path == null) {
                path = stringValue(module, keywordArgument(module, args, "path"));
            }
            if (path == null) {
                path = "";
            }
            if (httpMethod.isEmpty()) {
                httpMethod = methodsArgument(module, keywordArgument(module, args, "methods"));
            }

            emitRoutes(fn, router, httpMethod, path, dependencyNames(module, keywordArgument(module, args, "dependencies")));
        }
    }

    /** router.add_api_route("/health", health, methods=["GET"]) 로 단 라우트 */
    private void addApiRoutes(FunctionInfo context) {
        PythonModule module = context.module();
        for (TSNode call : calls(context.isModuleBody() ? module.root : context.node(), false)) {
            TSNode function = call.getChildByFieldName("function");
            if (!function.getType().equals("attribute")
                    || !module.text(function.getChildByFieldName("attribute")).equals("add_api_route")) {
                continue;
            }
            Router router = scopedRouter(context, module.text(function.getChildByFieldName("object")));
            TSNode args = call.getChildByFieldName("arguments");
            List<TSNode> positional = positionalArguments(args);
            TSNode endpoint = positional.size() >= 2 ? positional.get(1) : keywordArgument(module, args, "endpoint");
            FunctionInfo handler = router == null || endpoint == null ? null
                    : projectFunction(qualify(module.text(endpoint), context, Map.of()));
            if (handler == null) {
                continue;
            }
            String path = stringValue(module, positional.isEmpty() ? keywordArgument(module, args, "path") : positional.get(0));
            emitRoutes(handler, router, methodsArgument(module, keywordArgument(module, args, "methods")),
                    path == null ? "" : path, dependencyNames(module, keywordArgument(module, args, "dependencies")));
        }
    }

    /** 라우터가 열리는 접두사마다 진입점을 만들고, Depends 로 거는 함수를 핸들러가 부르는 것으로 잇는다 */
    private void emitRoutes(FunctionInfo fn, Router router, String httpMethod, String path, List<String> routeOwnDependencies) {
        PythonModule module = fn.module();
        List<String> routeDependencies = new ArrayList<>(routeOwnDependencies);
        routeDependencies.addAll(parameterDependencies(fn));
        Set<String> allDependencies = new LinkedHashSet<>();

        for (Mounted mount : mounted(router, new HashSet<>())) {
            String fullPath = joinPath(mount.prefix(), path);
            Set<String> dependencies = new LinkedHashSet<>(mount.dependencies());
            dependencies.addAll(routeDependencies);
            allDependencies.addAll(dependencies);
            Map<String, Object> props = new LinkedHashMap<>();
            props.put("httpMethod", httpMethod);
            props.put("path", fullPath);
            props.put("handler", fn.qualifiedName());
            props.put("framework", "fastapi");
            props.put("dependencies", List.copyOf(dependencies));
            props.put("language", "python");
            String entryKey = draft.addNode(new NodeDraft(CodeNodeKind.ENTRY_POINT,
                    httpMethod + " " + fullPath + " -> " + fn.qualifiedName(), module.filePath,
                    PythonModule.line(fn.outer()), PythonModule.endLine(fn.outer()), props));
            draft.addEdge(entryKey, methodKey(fn), CodeEdgeKind.ROUTES_TO);
        }
        // Depends 로 요청마다 실행되는 함수는 핸들러가 부르는 것으로 본다 (인증·DB 세션 등)
        for (String dependency : allDependencies) {
            FunctionInfo target = projectFunction(dependency);
            if (target != null) {
                draft.addEdge(methodKey(fn), methodKey(target), CodeEdgeKind.CALLS);
            }
        }
    }

    /** 파라미터 기본값·Annotated 안의 Depends(get_user) */
    private List<String> parameterDependencies(FunctionInfo fn) {
        List<String> result = new ArrayList<>();
        TSNode parameters = fn.node().getChildByFieldName("parameters");
        for (TSNode call : calls(parameters, true)) {
            String callee = qualify(fn.module().text(call.getChildByFieldName("function")), fn, Map.of());
            if (callee != null && DEPENDS.contains(callee)) {
                TSNode first = firstPositional(call.getChildByFieldName("arguments"));
                if (first != null) {
                    String target = qualify(fn.module().text(first), fn, Map.of());
                    result.add(target != null ? target : fn.module().text(first));
                }
            }
        }
        return result;
    }

    /** dependencies=[Depends(verify_token), ...] */
    private List<String> dependencyNames(PythonModule module, TSNode list) {
        List<String> result = new ArrayList<>();
        if (list == null) {
            return result;
        }
        for (TSNode call : calls(list, true)) {
            String callee = qualify(module.text(call.getChildByFieldName("function")), module.body, Map.of());
            if (callee != null && DEPENDS.contains(callee)) {
                TSNode first = firstPositional(call.getChildByFieldName("arguments"));
                if (first != null) {
                    String target = qualify(module.text(first), module.body, Map.of());
                    result.add(target != null ? target : module.text(first));
                }
            }
        }
        return result;
    }

    private String methodsArgument(PythonModule module, TSNode list) {
        if (list == null) {
            return "GET";
        }
        List<String> methods = new ArrayList<>();
        for (TSNode item : namedChildren(list)) {
            String value = stringValue(module, item);
            if (value != null) {
                methods.add(value.toUpperCase());
            }
        }
        return methods.isEmpty() ? "GET" : String.join(",", methods);
    }

    static String joinPath(String a, String b) {
        String joined = (a == null ? "" : a) + "/" + (b == null ? "" : b);
        joined = joined.replaceAll("/+", "/");
        if (joined.length() > 1 && joined.endsWith("/")) {
            joined = joined.substring(0, joined.length() - 1);
        }
        return joined;
    }

    // ---- 호출과 위험 지점 ----

    private void addCalls(FunctionInfo fn) {
        PythonModule module = fn.module();
        TSNode scope = fn.isModuleBody() ? module.root : fn.node().getChildByFieldName("body");
        Map<String, String> localTypes = new HashMap<>();
        Set<String> formattedStrings = new HashSet<>();
        collectLocals(module, fn, scope, localTypes, formattedStrings);

        for (TSNode call : calls(scope, false)) {
            TSNode function = call.getChildByFieldName("function");
            TSNode args = call.getChildByFieldName("arguments");
            String callee = qualifyExpression(module, function, fn, localTypes);

            FunctionInfo target = projectFunction(callee);
            if (target == null && callee != null) {
                ClassInfo cls = projectClass(callee);
                if (cls != null) {
                    target = cls.methods().get("__init__");
                    if (target == null) {
                        continue;
                    }
                }
            }
            if (target != null) {
                draft.addEdge(methodKey(fn), methodKey(target), CodeEdgeKind.CALLS);
                continue;
            }

            boolean matched = false;
            for (SinkRule rule : PythonSinkRules.matchAll(callee)) {
                if (isSafeCall(module, rule, callee, args, formattedStrings)) {
                    continue;
                }
                addSink(fn, call, rule, callee);
                matched = true;
                break;
            }
            if (!matched && function.getType().equals("attribute")) {
                String method = module.text(function.getChildByFieldName("attribute"));
                // 연결 객체 타입을 몰라도, 문자열을 조립해 execute 에 넘기면 SQL 인젝션 후보
                if (PythonSinkRules.isSqlExecuteMethod(method) && isFormatted(module, firstPositional(args), formattedStrings)) {
                    // 받는 객체 타입을 모르므로 코드에 쓴 그대로 (cursor.execute, self.conn.execute)
                    String api = module.text(function);
                    addSink(fn, call, new SinkRule(api.substring(0, Math.max(0, api.lastIndexOf('.'))), Set.of(method), "SQL", "CWE-89"), api);
                    matched = true;
                }
            }
            if (!matched && callee == null) {
                draft.countUnresolvedCall();
            }
        }
    }

    /** 고정 값만 넘기는 호출은 건너뛴다 (open("config.json"), subprocess.run(["ls"]), yaml.load(f, Loader=SafeLoader)) */
    private boolean isSafeCall(PythonModule module, SinkRule rule, String callee, TSNode args, Set<String> formattedStrings) {
        if (callee.startsWith("yaml.load") && !callee.contains("unsafe")) {
            TSNode loader = keywordArgument(module, args, "Loader");
            if (loader != null && module.text(loader).matches(".*\\b(C?SafeLoader|BaseLoader)\\b.*")) {
                return true;
            }
        }
        if (rule.category().equals("SQL")) {
            TSNode first = firstPositional(args);
            return first == null || !(isFormatted(module, first, formattedStrings) || isVariable(first));
        }
        if (!PythonSinkRules.safeWithLiteralArgument(rule.category())) {
            return false;
        }
        // 키워드 인자까지 모든 인자가 상수여야 안전하다 (create_subprocess_exec("nmap", target) 는 위험)
        for (TSNode arg : namedChildren(args)) {
            TSNode value = arg.getType().equals("keyword_argument") ? arg.getChildByFieldName("value") : arg;
            if (arg.getType().equals("comment")) {
                continue;
            }
            if (isNull(value) || !isConstant(module, value)) {
                return false;
            }
        }
        return true;
    }

    private static boolean isVariable(TSNode node) {
        return node.getType().equals("identifier") || node.getType().equals("attribute");
    }

    /** 문자열·숫자 상수, 또는 상수만 든 리스트·튜플 */
    private boolean isConstant(PythonModule module, TSNode node) {
        switch (node.getType()) {
            case "string" -> {
                return namedChildren(node).stream().noneMatch(c -> c.getType().equals("interpolation"));
            }
            case "concatenated_string" -> {
                return namedChildren(node).stream().allMatch(c -> isConstant(module, c));
            }
            case "integer", "float", "true", "false", "none" -> {
                return true;
            }
            case "list", "tuple" -> {
                return namedChildren(node).stream().allMatch(c -> isConstant(module, c));
            }
            default -> {
                return false;
            }
        }
    }

    /** 문자열을 조립했는지: f-string 에 값 넣기, % 포매팅, .format(), + 이어붙이기, 또는 그렇게 만든 변수 */
    private boolean isFormatted(PythonModule module, TSNode node, Set<String> formattedStrings) {
        if (node == null) {
            return false;
        }
        switch (node.getType()) {
            case "string" -> {
                return namedChildren(node).stream().anyMatch(c -> c.getType().equals("interpolation"));
            }
            case "concatenated_string" -> {
                return namedChildren(node).stream().anyMatch(c -> isFormatted(module, c, formattedStrings));
            }
            case "binary_operator" -> {
                TSNode operator = node.getChildByFieldName("operator");
                String op = module.text(operator);
                return (op.equals("%") || op.equals("+")) && (containsString(node) || isFormatted(module,
                        node.getChildByFieldName("left"), formattedStrings));
            }
            case "call" -> {
                TSNode function = node.getChildByFieldName("function");
                return function.getType().equals("attribute")
                        && module.text(function.getChildByFieldName("attribute")).equals("format");
            }
            case "identifier" -> {
                return formattedStrings.contains(module.text(node));
            }
            case "parenthesized_expression" -> {
                return isFormatted(module, firstNamedChild(node), formattedStrings);
            }
            default -> {
                return false;
            }
        }
    }

    private static boolean containsString(TSNode node) {
        if (node.getType().equals("string")) {
            return true;
        }
        for (TSNode child : namedChildren(node)) {
            if (containsString(child)) {
                return true;
            }
        }
        return false;
    }

    /** 함수 안의 "변수 = 호출" 대입과 with ... as 변수, 그리고 조립한 문자열 변수 */
    private void collectLocals(PythonModule module, FunctionInfo fn, TSNode node, Map<String, String> types, Set<String> formatted) {
        if (isNull(node)) {
            return;
        }
        String type = node.getType();
        if (!TSNode.eq(node, scopeOf(fn)) && (type.equals("function_definition") || type.equals("class_definition"))) {
            return;
        }
        if (type.equals("assignment")) {
            TSNode left = node.getChildByFieldName("left");
            TSNode right = node.getChildByFieldName("right");
            if (!isNull(left) && left.getType().equals("identifier") && !isNull(right)) {
                String name = module.text(left);
                TSNode value = unwrapAwait(right);
                if (value.getType().equals("call")) {
                    String callee = qualifyExpression(module, value.getChildByFieldName("function"), fn, types);
                    if (callee != null) {
                        types.put(name, callee);
                    }
                }
                if (isFormatted(module, right, formatted)) {
                    formatted.add(name);
                }
            }
        } else if (type.equals("as_pattern")) {
            TSNode value = unwrapAwait(firstNamedChild(node));
            TSNode alias = node.getChildByFieldName("alias");
            TSNode aliasName = isNull(alias) ? null : (alias.getType().equals("identifier") ? alias : firstNamedChild(alias));
            if (!isNull(value) && value.getType().equals("call") && !isNull(aliasName) && aliasName.getType().equals("identifier")) {
                String callee = qualifyExpression(module, value.getChildByFieldName("function"), fn, types);
                if (callee != null) {
                    types.put(module.text(aliasName), callee);
                }
            }
        }
        for (TSNode child : namedChildren(node)) {
            collectLocals(module, fn, child, types, formatted);
        }
    }

    private static TSNode scopeOf(FunctionInfo fn) {
        return fn.isModuleBody() ? fn.module().root : fn.node();
    }

    private static TSNode unwrapAwait(TSNode node) {
        if (!isNull(node) && node.getType().equals("await")) {
            TSNode inner = firstNamedChild(node);
            return isNull(inner) ? node : inner;
        }
        return node;
    }

    private void addSink(FunctionInfo caller, TSNode call, SinkRule rule, String api) {
        PythonModule module = caller.module();
        int line = PythonModule.line(call);
        int column = PythonModule.column(call);
        String snippet = module.text(call);
        if (snippet.length() > SNIPPET_MAX_LENGTH) {
            snippet = snippet.substring(0, SNIPPET_MAX_LENGTH) + "...";
        }
        Map<String, Object> props = new LinkedHashMap<>();
        props.put("category", rule.category());
        props.put("cwe", rule.cwe());
        props.put("api", api);
        props.put("method", caller.qualifiedName());
        props.put("snippet", snippet);
        props.put("language", "python");

        String callerKey = methodKey(caller);
        if (caller.isModuleBody() && createdBodies.add(caller.qualifiedName())) {
            // 모듈 최상위 코드는 위험 지점이 있을 때만 노드로 만든다
            String fileKey = CodeGraphDraft.key(CodeNodeKind.FILE, module.filePath);
            draft.addNode(new NodeDraft(CodeNodeKind.METHOD, caller.qualifiedName(), module.filePath, 1, null,
                    Map.of("name", "<module>", "annotations", List.of(), "language", "python")));
            draft.addEdge(fileKey, callerKey, CodeEdgeKind.CONTAINS);
        }
        String sinkKey = draft.addNode(new NodeDraft(CodeNodeKind.SINK,
                caller.qualifiedName() + "@L" + line + ":" + column + " " + api,
                module.filePath, line, PythonModule.endLine(call), props));
        draft.addEdge(callerKey, sinkKey, CodeEdgeKind.CALLS);
    }

    // ---- 이름 정규화 ----

    /** 호출 대상 식 → 정규화 이름. 모르면 null */
    private String qualifyExpression(PythonModule module, TSNode expr, FunctionInfo context, Map<String, String> localTypes) {
        if (isNull(expr)) {
            return null;
        }
        switch (expr.getType()) {
            case "identifier" -> {
                return qualify(module.text(expr), context, localTypes);
            }
            case "attribute" -> {
                String object = qualifyExpression(module, expr.getChildByFieldName("object"), context, localTypes);
                return object == null ? null : object + "." + module.text(expr.getChildByFieldName("attribute"));
            }
            case "call" -> {
                // httpx.Client().get(...) 처럼 만들자마자 부르는 호출: 만든 타입 이름
                return qualifyExpression(module, expr.getChildByFieldName("function"), context, localTypes);
            }
            case "await", "parenthesized_expression" -> {
                return qualifyExpression(module, firstNamedChild(expr), context, localTypes);
            }
            default -> {
                return null;
            }
        }
    }

    /** 점으로 이은 이름(a.b.c)의 첫 부분을 지역 변수·self·모듈 정의·import 로 푼다 */
    String qualify(String dotted, FunctionInfo context, Map<String, String> localTypes) {
        return qualify(dotted, context, localTypes, 0);
    }

    private String qualify(String dotted, FunctionInfo context, Map<String, String> localTypes, int depth) {
        if (depth > 5 || dotted == null || dotted.isEmpty() || !dotted.matches("[\\w.]+")) {
            return null;
        }
        PythonModule module = context.module();
        int dot = dotted.indexOf('.');
        String head = dot < 0 ? dotted : dotted.substring(0, dot);
        String rest = dot < 0 ? "" : dotted.substring(dot);

        if ((head.equals("self") || head.equals("cls")) && context.owner() != null) {
            return context.owner().qualifiedName() + rest;
        }
        if (localTypes.containsKey(head)) {
            return localTypes.get(head) + rest;
        }
        // 같은 모듈의 함수·클래스 (중첩 함수는 바깥 함수 이름 아래에 있다)
        if (!context.isModuleBody() && functions.containsKey(context.qualifiedName() + "." + head)) {
            return context.qualifiedName() + "." + head + rest;
        }
        if (module.functions.containsKey(module.name + "." + head) || module.classes.containsKey(module.name + "." + head)) {
            return module.name + "." + head + rest;
        }
        if (module.imports.containsKey(head)) {
            return module.imports.get(head) + rest;
        }
        if (module.moduleAssignments.containsKey(head)) {
            TSNode value = module.moduleAssignments.get(head);
            if (value.getType().equals("call")) {
                String callee = qualify(module.text(value.getChildByFieldName("function")), module.body, Map.of(), depth + 1);
                // 라우터·앱 변수는 변수 자체를 가리키고, 그 밖의 객체는 만든 타입을 가리킨다
                if (callee != null && (FASTAPI_APP_TYPES.contains(callee) || PythonWebFrameworks.ROUTER_OBJECT_TYPES.contains(callee)
                        || isRouterSubclass(callee))) {
                    return module.name + "." + head + rest;
                }
                // reports = build_router(...) 처럼 함수가 돌려준 라우터를 받은 변수
                if (routers.containsKey(module.name + "." + head)) {
                    return module.name + "." + head + rest;
                }
                return callee == null ? null : callee + rest;
            }
            return module.name + "." + head + rest;
        }
        if (dot < 0 && BUILTINS.contains(head)) {
            return "builtins." + head;
        }
        return null;
    }

    /** 정규화 이름 → 프로젝트 함수. 모듈 이름은 저장소 폴더 구조와 import 가 달라도 접미사로 맞춘다 */
    FunctionInfo projectFunction(String qualified) {
        if (qualified == null) {
            return null;
        }
        FunctionInfo exact = functions.get(qualified);
        if (exact != null) {
            return exact;
        }
        String[] parts = qualified.split("\\.");
        for (int i = parts.length - 1; i >= 1; i--) {
            PythonModule module = moduleBySuffix.get(String.join(".", java.util.Arrays.copyOfRange(parts, 0, i)));
            if (module == null) {
                continue;
            }
            String inModule = module.name + "." + String.join(".", java.util.Arrays.copyOfRange(parts, i, parts.length));
            FunctionInfo fn = functions.get(inModule);
            if (fn != null) {
                return fn;
            }
            // 클래스.메서드인데 부모 클래스에 정의된 경우
            int lastDot = inModule.lastIndexOf('.');
            ClassInfo cls = classes.get(inModule.substring(0, lastDot));
            if (cls != null) {
                return inheritedMethod(cls, inModule.substring(lastDot + 1));
            }
            // from pkg import module 처럼 모듈 자체를 가져온 경우는 다음 접두사로
        }
        int lastDot = qualified.lastIndexOf('.');
        if (lastDot > 0) {
            ClassInfo cls = classes.get(qualified.substring(0, lastDot));
            if (cls != null) {
                return inheritedMethod(cls, qualified.substring(lastDot + 1));
            }
        }
        return null;
    }

    FunctionInfo inheritedMethod(ClassInfo cls, String name) {
        FunctionInfo own = cls.methods().get(name);
        if (own != null) {
            return own;
        }
        for (ClassInfo ancestor : ancestors(cls)) {
            FunctionInfo inherited = ancestor.methods().get(name);
            if (inherited != null) {
                return inherited;
            }
        }
        return null;
    }

    /** 모듈 이름(접미사도 됨) → 모듈. 없거나 겹치면 null */
    PythonModule moduleBySuffix(String name) {
        return name == null ? null : moduleBySuffix.get(name);
    }

    ClassInfo projectClass(String qualified) {
        if (qualified == null) {
            return null;
        }
        ClassInfo exact = classes.get(qualified);
        if (exact != null) {
            return exact;
        }
        String[] parts = qualified.split("\\.");
        for (int i = parts.length - 1; i >= 1; i--) {
            PythonModule module = moduleBySuffix.get(String.join(".", java.util.Arrays.copyOfRange(parts, 0, i)));
            if (module != null) {
                ClassInfo cls = classes.get(module.name + "." + String.join(".", java.util.Arrays.copyOfRange(parts, i, parts.length)));
                if (cls != null) {
                    return cls;
                }
            }
        }
        return null;
    }

    // ---- 트리 도우미 ----

    /** 노드 아래의 호출. 중첩 함수·클래스 정의 안은 그 함수 몫이라 들어가지 않는다 (includeNested 면 들어감) */
    static List<TSNode> calls(TSNode node, boolean includeNested) {
        List<TSNode> result = new ArrayList<>();
        collectCalls(node, includeNested, result, true);
        return result;
    }

    private static void collectCalls(TSNode node, boolean includeNested, List<TSNode> out, boolean top) {
        if (isNull(node)) {
            return;
        }
        String type = node.getType();
        if (!top && !includeNested && (type.equals("function_definition") || type.equals("class_definition")
                || type.equals("decorated_definition"))) {
            return;
        }
        if (type.equals("call")) {
            out.add(node);
        }
        for (TSNode child : namedChildren(node)) {
            collectCalls(child, includeNested, out, false);
        }
    }

    static TSNode firstPositional(TSNode args) {
        if (isNull(args)) {
            return null;
        }
        for (TSNode child : namedChildren(args)) {
            String type = child.getType();
            if (!type.equals("keyword_argument") && !type.equals("list_splat") && !type.equals("dictionary_splat")
                    && !type.equals("comment")) {
                return child;
            }
        }
        return null;
    }

    /** 위치 인자들 (키워드 인자, *args, **kwargs 빼고) */
    static List<TSNode> positionalArguments(TSNode args) {
        List<TSNode> result = new ArrayList<>();
        if (isNull(args)) {
            return result;
        }
        for (TSNode child : namedChildren(args)) {
            String type = child.getType();
            if (!type.equals("keyword_argument") && !type.equals("list_splat") && !type.equals("dictionary_splat")
                    && !type.equals("comment")) {
                result.add(child);
            }
        }
        return result;
    }

    static TSNode keywordArgument(PythonModule module, TSNode args, String name) {
        if (isNull(args)) {
            return null;
        }
        for (TSNode child : namedChildren(args)) {
            if (child.getType().equals("keyword_argument")) {
                TSNode key = child.getChildByFieldName("name");
                if (!isNull(key) && module.text(key).equals(name)) {
                    TSNode value = child.getChildByFieldName("value");
                    return isNull(value) ? null : value;
                }
            }
        }
        return null;
    }

    /** 고정 문자열 값. f-string 등 값을 모르면 null */
    static String stringValue(PythonModule module, TSNode node) {
        if (node == null || !node.getType().equals("string")) {
            return null;
        }
        StringBuilder sb = new StringBuilder();
        for (TSNode child : namedChildren(node)) {
            switch (child.getType()) {
                case "string_content" -> sb.append(module.text(child));
                case "interpolation" -> sb.append("{").append(module.text(firstNamedChild(child))).append("}");
                default -> {
                }
            }
        }
        return sb.toString();
    }

    /**
     * 경로·접두사 식의 문자열 값. 문자열, 상수 이름(다른 모듈에서 import 한 것 포함), 설정 객체 속성
     * (settings = Settings() 의 class Settings: API_V1_STR = "/api/v1"), + 로 이은 식을 푼다.
     * f-string 의 {식} 은 같은 방법으로 풀고 못 풀면 빈 문자열로 본다 (하위 경로 배포용 접두사 변수 등, 대개 기본값이 ""). 모르면 null
     */
    String resolvedString(PythonModule module, TSNode node) {
        return resolvedString(module, node, 0);
    }

    private String resolvedString(PythonModule module, TSNode node, int depth) {
        if (node == null || node.isNull() || depth > 6) {
            return null;
        }
        switch (node.getType()) {
            case "string" -> {
                StringBuilder sb = new StringBuilder();
                for (TSNode child : namedChildren(node)) {
                    switch (child.getType()) {
                        case "string_content" -> sb.append(module.text(child));
                        case "interpolation" -> {
                            String value = resolvedString(module, firstNamedChild(child), depth + 1);
                            sb.append(value == null ? "" : value);
                        }
                        default -> {
                        }
                    }
                }
                return sb.toString();
            }
            case "concatenated_string" -> {
                StringBuilder sb = new StringBuilder();
                for (TSNode child : namedChildren(node)) {
                    String value = resolvedString(module, child, depth + 1);
                    if (value == null) {
                        return null;
                    }
                    sb.append(value);
                }
                return sb.toString();
            }
            case "identifier", "attribute" -> {
                if (node.getType().equals("identifier")) {
                    TSNode value = module.moduleAssignments.get(module.text(node));
                    if (value != null) {
                        return resolvedString(module, value, depth + 1);
                    }
                }
                return constantValue(qualify(module.text(node), module.body, Map.of()), depth + 1);
            }
            case "parenthesized_expression" -> {
                return resolvedString(module, firstNamedChild(node), depth + 1);
            }
            case "binary_operator" -> {
                TSNode operator = node.getChildByFieldName("operator");
                if (operator == null || operator.isNull() || !module.text(operator).equals("+")) {
                    return null;
                }
                String left = resolvedString(module, node.getChildByFieldName("left"), depth + 1);
                String right = resolvedString(module, node.getChildByFieldName("right"), depth + 1);
                return left == null || right == null ? null : left + right;
            }
            default -> {
                return null;
            }
        }
    }

    /** 정규화 이름(모듈.상수, 모듈.객체.속성, 모듈.클래스.속성)의 문자열 값. 모르면 null */
    private String constantValue(String qualified, int depth) {
        if (qualified == null || depth > 6) {
            return null;
        }
        int dot = qualified.lastIndexOf('.');
        if (dot < 0) {
            return null;
        }
        String owner = qualified.substring(0, dot);
        String name = qualified.substring(dot + 1);
        PythonModule module = moduleBySuffix.get(owner);
        if (module != null) {
            TSNode value = module.moduleAssignments.get(name);
            return value == null ? null : resolvedString(module, value, depth + 1);
        }
        ClassInfo cls = projectClass(owner);
        int ownerDot = owner.lastIndexOf('.');
        if (cls == null && ownerDot > 0) {
            // 모듈.객체.속성: 객체 = 클래스() 면 그 클래스의 속성 기본값
            PythonModule objectModule = moduleBySuffix.get(owner.substring(0, ownerDot));
            TSNode object = objectModule == null ? null : objectModule.moduleAssignments.get(owner.substring(ownerDot + 1));
            if (object != null && object.getType().equals("call")) {
                cls = projectClass(qualify(objectModule.text(object.getChildByFieldName("function")), objectModule.body, Map.of()));
            }
        }
        if (cls == null) {
            return null;
        }
        List<ClassInfo> lineage = new ArrayList<>(List.of(cls));
        lineage.addAll(ancestors(cls));
        for (ClassInfo c : lineage) {
            for (TSNode statement : namedChildren(c.node().getChildByFieldName("body"))) {
                TSNode expr = statement.getType().equals("expression_statement") ? firstNamedChild(statement) : null;
                if (!isNull(expr) && expr.getType().equals("assignment") && c.module().text(expr.getChildByFieldName("left")).equals(name)) {
                    // API_V1_STR = "/api/v1" 와 API_V1_STR: str = "/api/v1"
                    return resolvedString(c.module(), expr.getChildByFieldName("right"), depth + 1);
                }
            }
        }
        return null;
    }

    static String methodKey(FunctionInfo fn) {
        return CodeGraphDraft.key(CodeNodeKind.METHOD, fn.qualifiedName());
    }

    private static NodeDraft node(CodeNodeKind kind, String qualifiedName, PythonModule module, TSNode astNode,
                                  Map<String, Object> props) {
        Integer begin = astNode == null ? null : PythonModule.line(astNode);
        Integer end = astNode == null ? null : PythonModule.endLine(astNode);
        return new NodeDraft(kind, qualifiedName, module.filePath, begin, end, props);
    }
}
