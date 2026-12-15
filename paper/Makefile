TECTONIC ?= tectonic

.PHONY: pdf clean

pdf: main.pdf

main.pdf: main.tex references.bib sections/*.tex figures/*.pdf
	$(TECTONIC) -X compile main.tex

clean:
	rm -f main.pdf *.aux *.bbl *.blg *.log *.out *.toc
