package com.codeagent.core.php;

import com.codeagent.core.CodeGraphEngine;
import com.codeagent.core.model.CodeGraphDraft.NodeDraft;
import com.codeagent.core.model.CodeNodeKind;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

/**
 * 파싱이 까다로운 PHP 파일 하나가 전체 load 를 중단시키면 안 된다 (그 파일/항목만 건너뛰고 계속).
 * 회귀 대상: appwrite general.php 가 Slim·CodeIgniter 라우트 탐지(PhpRoutes.routerContext)에서
 * tree-sitter null-node 에 getParent() 를 호출해 TSException 으로 전체를 죽이던 버그.
 */
class PhpRobustnessTest {

    @TempDir
    Path root;

    private void write(String relative, String code) throws IOException {
        Path file = root.resolve(relative);
        Files.createDirectories(file.getParent());
        Files.writeString(file, code);
    }

    @Test
    void 최상위함수_파라미터를_라우터처럼_호출해도_크래시없이_파싱된다() throws IOException {
        // getParent() 사슬이 트리 루트(null-node)에 닿던 최소 재현 패턴
        write("app/boot.php", """
                <?php
                function boot($group) {
                    $group->get('/x', 'h');
                }
                """);

        CodeGraphEngine.Result[] holder = new CodeGraphEngine.Result[1];
        assertThatCode(() -> holder[0] = CodeGraphEngine.analyze(root)).doesNotThrowAnyException();

        CodeGraphEngine.Result result = holder[0];
        // 전체가 중단되지 않고 파일·함수 노드가 그래프에 들어온다
        assertThat(result.draft().nodes().stream().map(NodeDraft::kind))
                .contains(CodeNodeKind.FILE, CodeNodeKind.METHOD);
    }

    @Test
    void 까다로운_파일이_있어도_정상_파일은_그래프에_남는다() throws IOException {
        // 라우트 탐지에서 터질 수 있는 파일
        write("app/boot.php", """
                <?php
                function boot($group) {
                    $group->get('/x', 'h');
                }
                """);
        // 아무 문제 없는 일반 컨트롤러
        write("app/Http/Controllers/ProductController.php", """
                <?php
                namespace App\\Http\\Controllers;

                class ProductController {
                    public function search() {
                        return 1;
                    }
                }
                """);

        CodeGraphEngine.Result result = CodeGraphEngine.analyze(root);

        // 정상 파일의 클래스·메서드가 살아남는다
        assertThat(result.draft().nodes())
                .anyMatch(n -> n.kind() == CodeNodeKind.CLASS
                        && n.qualifiedName().contains("ProductController"))
                .anyMatch(n -> n.kind() == CodeNodeKind.METHOD
                        && n.qualifiedName().contains("search"));
    }
}
