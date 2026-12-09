# 포트폴리오

`site/`의 공개 포트폴리오입니다.

## 사이트 미리보기

저장소 루트에서 Git Bash로 실행하고 `http://127.0.0.1:8000/site/`를 여세요. `<repo>`는 저장소의 실제 경로로 바꾸세요.

```bash
python -m http.server 8000 --bind 127.0.0.1 --directory <repo>
```

Windows에서는 `scripts\preview.bat`을 더블클릭해도 됩니다. 서버를 시작하고 브라우저에서 사이트를 엽니다.
중지하려면 창에서 Ctrl+C를 누르세요.

## PDF 만들기

저장소 루트에서 Git Bash로 아래 한 줄을 실행하세요. Edge(없으면 Chrome)가 필요합니다.

```bash
bash scripts/make-pdf.sh
```

결과는 `out/portfolio.pdf`에 저장됩니다. 로컬에서만 만들며 Git에 올라가거나 사이트에 게시되지 않습니다. 첫 번째 인자로 다른 저장 경로를 지정할 수 있습니다.
